"""
CFF Deflattener — Hex-Rays Microcode Optimizer
================================================
Removes OLLVM/Hikari-style control-flow flattening at decompilation time.
Works as an optblock_t callback — every function auto-deflattened on F5.

    import cff_deflat
    cff_deflat.start()   # install
    cff_deflat.stop()    # uninstall

Based on HexRaysDeob algorithm + d810 cfg_utils for proper pred/succ management.
"""

import ida_hexrays as hr
import ida_funcs
import ida_idaapi

M_JZ   = hr.m_jz
M_JNZ  = hr.m_jnz
M_GOTO = hr.m_goto
M_MOV  = hr.m_mov

_CMP_OPS = set()
for _n in ('m_jz','m_jnz','m_jg','m_jge','m_jl','m_jle',
           'm_ja','m_jae','m_jb','m_jbe','m_jcnd','m_jtbl'):
    _o = getattr(hr, _n, None)
    if _o is not None:
        _CMP_OPS.add(_o)

BLT_1WAY = getattr(hr, 'BLT_1WAY', 1)
MBL_GOTO = getattr(hr, 'MBL_GOTO', 0x20)


def _is_num(m):
    return m is not None and m.t == hr.mop_n

def _num(m):
    return m.nnn.value if _is_num(m) else None

def _mop_eq(a, b):
    if a is None or b is None or a.t != b.t:
        return False
    if a.t == hr.mop_r: return a.r == b.r
    if a.t == hr.mop_S: return a.s.off == b.s.off
    return False

def _ninst(blk):
    n, i = 0, blk.head
    while i: n += 1; i = i.next
    return n


# ── CFG modification (from d810 pattern) ────────────────────────────

def _change_goto_target(blk, old_target, new_target):
    """
    Redirect a 1-way block's goto from old_target to new_target.
    Properly updates pred/succ lists so Hex-Rays verifier passes.
    Returns True on success.
    """
    mba = blk.mba
    tail = blk.tail
    if tail is None:
        return False
    if tail.opcode != M_GOTO or tail.l.t != hr.mop_b:
        return False
    if tail.l.b != old_target:
        return False
    if new_target == old_target or new_target == blk.serial:
        return False

    # 1. Modify the goto instruction
    tail.l.make_blkref(new_target)

    # 2. Update successor list of this block
    blk.succset._del(old_target)
    blk.succset.push_back(new_target)
    blk.mark_lists_dirty()

    # 3. Update predecessor list of old target (remove us)
    old_blk = mba.get_mblock(old_target)
    old_blk.predset._del(blk.serial)
    if old_blk.serial != mba.qty - 1:
        old_blk.mark_lists_dirty()

    # 4. Update predecessor list of new target (add us)
    new_blk = mba.get_mblock(new_target)
    new_blk.predset.push_back(blk.serial)
    if new_blk.serial != mba.qty - 1:
        new_blk.mark_lists_dirty()

    return True


# ── Dispatcher analysis ─────────────────────────────────────────────

def _find_dispatcher(mba):
    best, mp = -1, 3
    for i in range(mba.qty):
        np = mba.get_mblock(i).npred()
        if np > mp: best, mp = i, np
    return best


def _build_reg_map(mba):
    """Scan all blocks for `mov #CONST, reg` → register constant map."""
    rm = {}
    for i in range(mba.qty):
        insn = mba.get_mblock(i).head
        while insn:
            if insn.opcode == M_MOV and _is_num(insn.l) and insn.d.t == hr.mop_r:
                rm[insn.d.r] = _num(insn.l)
            insn = insn.next
    return rm


def _find_state_var(mba, disp_serial):
    """Find state variable, its constants, and dispatcher-internal blocks."""
    reg_map = _build_reg_map(mba)

    # Step 1: find state variable — the register in the dispatcher entry's
    # comparison that is compared against most distinct constants.
    # IMPORTANT: check the dispatcher entry block FIRST (not the whole tree)
    # to avoid picking a copy register (e.g. w9 from `mov x8, x9`).
    disp_entry_blk = mba.get_mblock(disp_serial)
    entry_cmp_regs = {}  # reg → set of consts
    insn = disp_entry_blk.head
    while insn:
        if insn.opcode in _CMP_OPS:
            for sv_op, cv_op in ((insn.l, insn.r), (insn.r, insn.l)):
                if sv_op.t == hr.mop_r:
                    c = reg_map.get(cv_op.r) if cv_op.t == hr.mop_r else (_num(cv_op) if _is_num(cv_op) else None)
                    if c is not None:
                        entry_cmp_regs.setdefault(sv_op.r, set()).add(c)
        insn = insn.next

    # Walk dispatcher tree to collect all compared constants
    var_info = {}
    disp_blks = set()
    queue = [disp_serial]
    while queue:
        s = queue.pop(0)
        if s in disp_blks: continue
        disp_blks.add(s)
        insn = mba.get_mblock(s).head
        while insn:
            if insn.opcode in _CMP_OPS:
                for sv_op, cv_op in ((insn.l, insn.r), (insn.r, insn.l)):
                    if sv_op.t == hr.mop_r:
                        c = reg_map.get(cv_op.r) if cv_op.t == hr.mop_r else (_num(cv_op) if _is_num(cv_op) else None)
                        if c is not None:
                            var_info.setdefault(sv_op.r, set()).add(c)
            insn = insn.next
        blk = mba.get_mblock(s)
        for j in range(blk.nsucc()):
            succ = blk.succ(j)
            if succ not in disp_blks and _ninst(mba.get_mblock(succ)) <= 6:
                queue.append(succ)

    if not var_info: return None, set(), set()

    # Prefer the register from the dispatcher entry block
    best = None
    if entry_cmp_regs:
        best = max(entry_cmp_regs, key=lambda k: len(entry_cmp_regs[k]))
    if best is None or best not in var_info or len(var_info[best]) < 3:
        best = max(var_info, key=lambda k: len(var_info[k]))
    if len(var_info[best]) < 3: return None, set(), set()

    sv = hr.mop_t()
    sv.make_reg(best, 4)
    sv_reg = best

    # Step 2: collect state values from EQUALITY comparisons only
    # JZ/JNZ = state values, JG/JLE = range thresholds (exclude)
    eq_states = set()
    for s in disp_blks:
        insn = mba.get_mblock(s).head
        while insn:
            if insn.opcode in (M_JZ, M_JNZ):
                for sv_op, cv_op in ((insn.l, insn.r), (insn.r, insn.l)):
                    if sv_op.t == hr.mop_r and sv_op.r == sv_reg:
                        c = reg_map.get(cv_op.r) if cv_op.t == hr.mop_r else (_num(cv_op) if _is_num(cv_op) else None)
                        if c is not None:
                            eq_states.add(c)
            insn = insn.next

    # Also add values directly assigned to sv in flat blocks
    for i in range(mba.qty):
        if i in disp_blks: continue
        insn = mba.get_mblock(i).head
        while insn:
            if insn.opcode == M_MOV and _is_num(insn.l) and insn.d.t == hr.mop_r:
                r = insn.d.r
                if r == sv_reg or r == sv_reg - 1 or r == sv_reg + 1:
                    eq_states.add(_num(insn.l))
            insn = insn.next

    assigned_states = eq_states if len(eq_states) >= 3 else var_info[best]

    # Step 3: Restrict disp_blks to blocks that contain at least one sv comparison
    # Exclude pure goto blocks (they're trampolines, not dispatcher logic)
    real_disp = set()
    for s in disp_blks:
        blk = mba.get_mblock(s)
        has_sv_cmp = False
        insn = blk.head
        while insn:
            if insn.opcode in _CMP_OPS:
                for op in (insn.l, insn.r):
                    if op.t == hr.mop_r and op.r == sv_reg:
                        has_sv_cmp = True
            insn = insn.next
        if has_sv_cmp:
            real_disp.add(s)

    return sv, assigned_states, real_disp


def _build_state_map(mba, sv, disp_blks, all_consts):
    """
    Build state_value → target_block_serial by walking the full dispatcher tree.
    """
    reg_map = _build_reg_map(mba)
    sm = {}
    sv_reg = sv.r if sv.t == hr.mop_r else -1

    all_disp_nodes = set(disp_blks)

    def _resolve_const(cop):
        if _is_num(cop): return _num(cop)
        if cop.t == hr.mop_r: return reg_map.get(cop.r)
        return None

    def _get_sv_const(insn):
        """Extract constant compared against sv in this instruction."""
        for sop, cop in ((insn.l, insn.r), (insn.r, insn.l)):
            if _mop_eq(sop, sv):
                return _resolve_const(cop)
        return None

    def _s32(v):
        v &= 0xFFFFFFFF
        return v - 0x100000000 if v >= 0x80000000 else v

    def _follow_goto(serial, depth=0):
        """Follow through goto-only and dispatcher blocks to find state entry."""
        if depth > 10 or serial >= mba.qty:
            return serial
        b = mba.get_mblock(serial)
        # Pure goto block → follow
        if _ninst(b) == 1 and b.head.opcode == M_GOTO and b.head.l.t == hr.mop_b:
            return _follow_goto(b.head.l.b, depth + 1)
        # Dispatcher node → NOT a state entry, but don't follow (walker handles these)
        if serial in all_disp_nodes:
            return serial
        return serial

    def _walk(serial, possible_states, visited, depth=0):
        """Recursively walk dispatcher tree, narrowing possible states."""
        if serial in visited or serial >= mba.qty or depth > 50 or len(visited) > 500:
            return
        visited.add(serial)
        blk = mba.get_mblock(serial)
        insn = blk.head

        # Find the conditional branch in this block
        while insn:
            if insn.opcode in _CMP_OPS and insn.d and insn.d.t == hr.mop_b:
                c = _get_sv_const(insn)
                if c is None:
                    insn = insn.next
                    continue

                target = insn.d.b
                succs = [blk.succ(j) for j in range(blk.nsucc())]
                fallthrough = [s for s in succs if s != target]
                ft = fallthrough[0] if fallthrough else serial + 1

                if insn.opcode == M_JZ:
                    # JZ: target = sv == c, fallthrough = sv != c
                    real = _follow_goto(target, 0)
                    sm[c] = real
                    remaining = possible_states - {c}
                    if len(remaining) == 1:
                        v = next(iter(remaining))
                        real_ft = _follow_goto(ft, 0)
                        sm[v] = real_ft
                    else:
                        _walk(ft, remaining, visited, depth+1)

                elif insn.opcode == M_JNZ:
                    # JNZ: target = sv != c, fallthrough = sv == c
                    real_ft = _follow_goto(ft, 0)
                    sm[c] = real_ft
                    remaining = possible_states - {c}
                    if len(remaining) == 1:
                        v = next(iter(remaining))
                        real_t = _follow_goto(target, 0)
                        sm[v] = real_t
                    else:
                        _walk(target, remaining, visited, depth+1)

                else:
                    # Range comparison (jg, jle, etc.)
                    cs = _s32(c)
                    M_JG = getattr(hr, 'm_jg', None)
                    M_JGE = getattr(hr, 'm_jge', None)
                    M_JL = getattr(hr, 'm_jl', None)
                    M_JLE = getattr(hr, 'm_jle', None)

                    if insn.opcode == M_JG or insn.opcode == getattr(hr, 'm_ja', None):
                        t_set = {s for s in possible_states if _s32(s) > cs}
                        f_set = {s for s in possible_states if _s32(s) <= cs}
                    elif insn.opcode == M_JGE or insn.opcode == getattr(hr, 'm_jae', None):
                        t_set = {s for s in possible_states if _s32(s) >= cs}
                        f_set = {s for s in possible_states if _s32(s) < cs}
                    elif insn.opcode == M_JL or insn.opcode == getattr(hr, 'm_jb', None):
                        t_set = {s for s in possible_states if _s32(s) < cs}
                        f_set = {s for s in possible_states if _s32(s) >= cs}
                    elif insn.opcode == M_JLE or insn.opcode == getattr(hr, 'm_jbe', None):
                        t_set = {s for s in possible_states if _s32(s) <= cs}
                        f_set = {s for s in possible_states if _s32(s) > cs}
                    else:
                        return

                    if len(t_set) == 1:
                        v = next(iter(t_set))
                        sm[v] = _follow_goto(target, 0)
                    elif len(t_set) > 1:
                        _walk(target, t_set, visited, depth+1)

                    if len(f_set) == 1:
                        v = next(iter(f_set))
                        sm[v] = _follow_goto(ft, 0)
                    elif len(f_set) > 1:
                        _walk(ft, f_set, visited, depth+1)

                return
            insn = insn.next

        # No sv-conditional found — check if it's a goto trampoline
        if blk.head and blk.head.opcode == M_GOTO and blk.head.l.t == hr.mop_b:
            target = blk.head.l.b
            if len(possible_states) == 1:
                v = next(iter(possible_states))
                sm[v] = _follow_goto(target, 0)
            elif len(possible_states) > 1:
                # Follow the goto — the target block may have more dispatcher logic
                _walk(target, possible_states, visited, depth+1)

    # Walk from ALL dispatcher nodes to build complete state map
    visited_walk = set()
    for entry in sorted(all_disp_nodes):
        if entry not in visited_walk:
            _walk(entry, set(all_consts), visited_walk)

    return sm


# ── State variable resolution ───────────────────────────────────────

def _resolve_sv_in_block(mba, serial, sv_reg, global_reg_map, disp_blks):
    """
    Find what constant value the state variable (sv_reg) holds at the end
    of block `serial`. Uses micro-emulation with set-valued registers
    to handle conditional assignments (CSEL/CMOV patterns).
    """
    M_CMOV = getattr(hr, 'm_cmov', None)  # conditional move if available

    def _scan_block(blk_serial, depth=0):
        if depth > 5 or blk_serial >= mba.qty or blk_serial in disp_blks:
            return None
        blk = mba.get_mblock(blk_serial)

        # Micro-emulate: track possible values per register
        local_regs = {}  # reg_id → set of possible values

        insn = blk.head
        while insn:
            if insn.opcode == M_MOV and insn.d.t == hr.mop_r:
                if _is_num(insn.l):
                    local_regs[insn.d.r] = {_num(insn.l)}
                elif insn.l.t == hr.mop_r:
                    src = insn.l.r
                    src_vals = local_regs.get(src)
                    if src_vals is None:
                        gv = global_reg_map.get(src)
                        src_vals = {gv} if gv is not None else None
                    if src_vals is not None:
                        local_regs[insn.d.r] = set(src_vals)
            # Handle conditional moves (CMOV/CSEL pattern)
            elif M_CMOV and insn.opcode == M_CMOV and insn.d.t == hr.mop_r:
                # CMOV: d = cond ? l : r
                vals = set()
                for op in (insn.l, insn.r):
                    if _is_num(op):
                        vals.add(_num(op))
                    elif op.t == hr.mop_r:
                        rv = local_regs.get(op.r)
                        if rv:
                            vals |= rv
                        else:
                            gv = global_reg_map.get(op.r)
                            if gv is not None:
                                vals.add(gv)
                if vals:
                    local_regs[insn.d.r] = vals
            insn = insn.next

        # Check sv_reg — return single value if unique
        for r in (sv_reg, sv_reg - 1, sv_reg + 1):
            if r in local_regs:
                vals = local_regs[r]
                if len(vals) == 1:
                    return next(iter(vals))
                return None  # ambiguous — conditional assignment

        # Not found in this block — try predecessors
        if blk.npred() == 1:
            return _scan_block(blk.pred(0), depth + 1)
        if blk.npred() > 1 and depth < 4:
            results = set()
            for j in range(min(blk.npred(), 8)):
                v = _scan_block(blk.pred(j), depth + 1)
                if v is not None:
                    results.add(v)
            if len(results) == 1:
                return next(iter(results))
        return None

    return _scan_block(serial)


# ── Forward dataflow: map goto-to-dispatcher blocks to state values ──

def _forward_map(mba, sv_reg, disp_blks, global_reg_map):
    """
    Forward analysis: for each `mov #CONST, sv_reg` anywhere in the function,
    follow CFG forward to find which goto-to-dispatcher block it reaches.
    Returns dict: goto_block_serial → state_value.
    """
    fwd = {}  # block_serial → state_value

    # Find all sites where sv_reg is assigned a known constant
    # Uses local propagation within each block
    assign_sites = []  # (block_serial, const_value)
    for i in range(mba.qty):
        blk = mba.get_mblock(i)
        local = {}
        insn = blk.head
        while insn:
            if insn.opcode == M_MOV and insn.d.t == hr.mop_r:
                r = insn.d.r
                if _is_num(insn.l):
                    local[r] = _num(insn.l)
                    if r == sv_reg or r == sv_reg - 1 or r == sv_reg + 1:
                        assign_sites.append((i, _num(insn.l)))
                elif insn.l.t == hr.mop_r:
                    src_val = local.get(insn.l.r, global_reg_map.get(insn.l.r))
                    if src_val is not None:
                        local[r] = src_val
                        if r == sv_reg or r == sv_reg - 1 or r == sv_reg + 1:
                            assign_sites.append((i, src_val))
            insn = insn.next

    # For each assignment site, follow CFG forward to find goto-to-dispatcher
    for start_blk, const_val in assign_sites:
        visited = set()
        queue = [start_blk]
        while queue:
            s = queue.pop(0)
            if s in visited:
                continue
            visited.add(s)
            if len(visited) > 20:  # limit search depth
                break
            blk = mba.get_mblock(s)
            tail = blk.tail
            # Check if this block has goto to dispatcher
            if tail and tail.opcode == M_GOTO and tail.l.t == hr.mop_b:
                if tail.l.b in disp_blks:
                    # Check sv_reg not overwritten between assignment and here
                    # (conservative: if same block as assignment, always OK;
                    #  if different block, check no mov to sv_reg in this block)
                    if s == start_blk:
                        fwd[s] = const_val
                    else:
                        overwritten = False
                        insn = blk.head
                        while insn:
                            if insn.opcode == M_MOV and insn.d.t == hr.mop_r:
                                r = insn.d.r
                                if r == sv_reg or r == sv_reg-1 or r == sv_reg+1:
                                    overwritten = True
                                    break
                            insn = insn.next
                        if not overwritten:
                            fwd[s] = const_val
                    continue
            # Follow successors (but not into dispatcher)
            for j in range(blk.nsucc()):
                succ = blk.succ(j)
                if succ not in disp_blks and succ not in visited:
                    queue.append(succ)

    return fwd


# ── Core deflattening ───────────────────────────────────────────────

def _deflat(mba):
    import time as _time
    _t0 = _time.monotonic()
    if mba.qty < 6: return 0
    disp = _find_dispatcher(mba)
    if disp < 0: return 0

    sv, consts, disp_blks = _find_state_var(mba, disp)
    if sv is None: return 0

    state_map = _build_state_map(mba, sv, disp_blks, consts)
    if len(state_map) < 2: return 0

    sv_reg = sv.r if sv.t == hr.mop_r else -1
    reg_map = _build_reg_map(mba)

    # Time guard
    if _time.monotonic() - _t0 > 5.0:
        return 0

    # Forward dataflow: precompute which goto-to-disp blocks have which state
    fwd_map = _forward_map(mba, sv_reg, disp_blks, reg_map)

    changes = 0
    for i in range(mba.qty):
        if i in disp_blks: continue
        blk = mba.get_mblock(i)
        tail = blk.tail
        if not tail or tail.opcode != M_GOTO or tail.l.t != hr.mop_b:
            continue
        goto_target = tail.l.b
        if goto_target not in disp_blks:
            continue
        # Skip dispatcher-internal trampolines (all predecessors are in dispatcher)
        all_preds_disp = True
        for j in range(blk.npred()):
            if blk.pred(j) not in disp_blks:
                all_preds_disp = False
                break
        if all_preds_disp and blk.npred() > 0:
            continue

        # Try: local propagation → predecessor trace → forward dataflow
        tv = _resolve_sv_in_block(mba, i, sv_reg, reg_map, disp_blks)
        if tv is None:
            tv = fwd_map.get(i)

        if tv is None or tv not in state_map:
            continue

        real = state_map[tv]
        if real >= mba.qty:
            continue
        # Skip only the main dispatcher entry (max-preds block)
        if real == disp:
            continue

        # Safety: don't redirect if target already has us as predecessor
        # (would create duplicate edge → verifier reject)
        target_blk = mba.get_mblock(real)
        already_pred = False
        for j in range(target_blk.npred()):
            if target_blk.pred(j) == i:
                already_pred = True
                break
        if already_pred:
            continue

        try:
            ok = _change_goto_target(blk, goto_target, real)
            if ok:
                changes += 1
        except Exception:
            pass

    if changes > 0:
        mba.mark_chains_dirty()
        try:
            mba.verify(True)
        except Exception:
            pass

    return changes


# ── optblock_t ──────────────────────────────────────────────────────

_TARGET_MAT = hr.MMAT_LOCOPT

class CFFDeflattener(hr.optblock_t):
    def __init__(self):
        hr.optblock_t.__init__(self)
        self._done = set()
        self._skip = set()
        self.stats = {}
        self.errors = {}
        self.active = True

    def func(self, blk):
        if not self.active: return 0
        mba = blk.mba
        if not mba or mba.maturity != _TARGET_MAT: return 0
        ea = mba.entry_ea
        if ea in self._done or ea in self._skip: return 0
        self._done.add(ea)

        try:
            ch = _deflat(mba)
        except Exception as e:
            self.errors[ea] = str(e)
            return 0

        if ch > 0:
            # Final verify — if it fails, function is corrupt, mark as skip
            try:
                mba.verify(True)
            except Exception:
                self._skip.add(ea)
                self.errors[ea] = "verify failed post-deflat"
                return 0
            name = ida_funcs.get_func_name(ea) or hex(ea)
            self.stats[ea] = (name, ch)

        return ch

    def reset(self):
        self._done.clear()
        self.stats.clear()
        self.errors.clear()


# ── Public API ──────────────────────────────────────────────────────

_inst = None

def start():
    global _inst
    if _inst: print("[cff] already on"); return
    _inst = CFFDeflattener()
    _inst.install()
    print("[cff] ON — F5 to decompile with deflattening")

def stop():
    global _inst
    if not _inst: print("[cff] already off"); return
    n, e = len(_inst.stats), len(_inst.errors)
    _inst.remove(); _inst = None
    print(f"[cff] OFF — {n} deflattened, {e} errors")

def toggle():
    stop() if _inst else start()

def status():
    print(f"[cff] {'ON' if _inst else 'OFF'}" +
          (f" — {len(_inst.stats)} deflat, {len(_inst.errors)} err" if _inst else ""))

if __name__ == "__main__":
    print("[cff] loaded. cff_deflat.start() to install.")
