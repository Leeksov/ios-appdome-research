"""
CFF (control-flow-flattening) deobfuscator for Appdome-protected functions.

Appdome's libloader uses Hikari/OLLVM-style state-machine flattening on every
security-sensitive function. The pattern is:

    int state = INIT;
    while (1) {
        switch (state) {
            case S0: <real block 0>; state = S1; break;
            case S1: <real block 1>; if (cond) state = S2; else state = S3; break;
            case S2: <real block 2>; state = EXIT; break;
            ...
            case EXIT: return result;
        }
    }

State IDs are random 32-bit constants (e.g. 1772681847, 1919569424). Without
deobfuscation, every IDA / hex-rays decompilation looks like a giant
state-machine spaghetti and reads identically across functions even when the
underlying logic differs.

This script reconstructs the CFG by:

  1. Decompiling the target function via Hex-Rays.
  2. Walking the ctree to find scalar locals that are BOTH compared against
     integer constants AND assigned integer constants — these are the
     state-variable candidates. Pick the one with the highest combined score.
  3. Splitting the function body into "case blocks" per state value: each
     `if (sv == K)` or `case K:` is an "entry" of state K.
  4. For each block, recording transitions `sv = K2` (immediate next state) —
     conditional or unconditional.
  5. Pruning the resulting state-graph (drop unreachable states, fold linear
     chains of single-successor states into one block) and printing a
     linearised pseudo-code listing + optionally a DOT graph.

Run inside IDA Pro:

    File → Script file → deobfuscate_cff.py
    >>> deob_cff(0x8A8904)               # by EA
    >>> deob_cff(idc.here())             # function at cursor
    >>> deob_cff_all_appdome()           # batch: every sub_* in security range

Output is written to stdout (IDA output window) and to
    /tmp/cff_<funcname>.c              — linearised C-like listing
    /tmp/cff_<funcname>.dot            — Graphviz DOT (optional)

Designed for ARM64 binaries; works on any architecture that Hex-Rays
supports because the analysis operates on the ctree, not on disassembly.

(c) 2026 appdome-research
"""

import os
import sys
from collections import defaultdict, OrderedDict

try:
    import idaapi
    import idautils
    import idc
    import ida_funcs
    import ida_hexrays as hr
    import ida_lines
    import ida_kernwin
except ImportError as e:
    sys.stderr.write("[deob_cff] this script must be run inside IDA Pro: %s\n" % e)
    raise


# --------------------------------------------------------------------------
# Hex-Rays AST helpers
# --------------------------------------------------------------------------

def _is_const_int(expr):
    """True if `expr` is a literal integer constant."""
    return expr is not None and expr.op == hr.cot_num


def _const_int_value(expr):
    """Read the constant value out of a `cot_num` expression."""
    return expr.numval()


def _is_lvar_ref(expr):
    """True if `expr` is a reference to a local variable (cot_var)."""
    return expr is not None and expr.op == hr.cot_var


def _lvar_index(expr):
    return expr.v.idx


def _lvar_name(cfunc, idx):
    return cfunc.lvars[idx].name


# --------------------------------------------------------------------------
# State-variable detection
# --------------------------------------------------------------------------

class _StateVarScorer(hr.ctree_visitor_t):
    """
    Walk the ctree and tally, per local variable:
        cmp_const_count  -- compared against an integer constant
        asg_const_count  -- assigned an integer constant
        const_values     -- set of all distinct constants seen on either side

    Also tracks indirect assignments: v_sv = v_other where v_other was
    previously assigned a constant. This catches patterns like:
        v3 = 2034126048; v11 = v3; ... v4 = v11;
    """

    def __init__(self):
        hr.ctree_visitor_t.__init__(self, hr.CV_FAST)
        self.cmp = defaultdict(int)
        self.asg = defaultdict(int)
        self.values = defaultdict(set)
        self.var_consts = defaultdict(set)  # idx -> set of consts assigned to it
        self.var_copies = []  # (dst_idx, src_idx) for v_dst = v_src

    def visit_expr(self, e):
        if e.op == hr.cot_asg and _is_lvar_ref(e.x):
            dst_idx = _lvar_index(e.x)
            if _is_const_int(e.y):
                self.asg[dst_idx] += 1
                k = _const_int_value(e.y)
                self.values[dst_idx].add(k)
                self.var_consts[dst_idx].add(k)
            elif _is_lvar_ref(e.y):
                src_idx = _lvar_index(e.y)
                self.var_copies.append((dst_idx, src_idx))

        elif e.op in (hr.cot_eq, hr.cot_ne, hr.cot_sle, hr.cot_sge,
                      hr.cot_slt, hr.cot_sgt, hr.cot_ule, hr.cot_uge,
                      hr.cot_ult, hr.cot_ugt):
            for a, b in ((e.x, e.y), (e.y, e.x)):
                if _is_lvar_ref(a) and _is_const_int(b):
                    idx = _lvar_index(a)
                    self.cmp[idx] += 1
                    self.values[idx].add(_const_int_value(b))
                    break
        return 0

    def propagate_copies(self):
        """Propagate constants through v_dst = v_src copy chains."""
        changed = True
        while changed:
            changed = False
            for dst, src in self.var_copies:
                src_consts = self.var_consts.get(src, set())
                before = len(self.values.get(dst, set()))
                self.values[dst] |= src_consts
                self.var_consts[dst] |= src_consts
                if len(self.values[dst]) > before:
                    changed = True
                    self.asg[dst] += len(src_consts)


def _find_state_var(cfunc):
    """Returns (lvar_idx, score, distinct_value_count, values_set) or None."""
    scorer = _StateVarScorer()
    scorer.apply_to(cfunc.body, None)

    # First pass: find best state var WITHOUT copy propagation
    best = None
    for idx in set(scorer.cmp) | set(scorer.asg):
        score = scorer.cmp[idx] + scorer.asg[idx]
        distinct = len(scorer.values[idx])
        if distinct >= 3 and score >= 4:
            row = (idx, score, distinct, scorer.values[idx])
            if best is None or (score, distinct) > (best[1], best[2]):
                best = row

    if best is None:
        return None

    # Second pass: propagate copies INTO the identified state var only
    sv_idx = best[0]
    for dst, src in scorer.var_copies:
        if dst == sv_idx:
            src_consts = scorer.var_consts.get(src, set())
            best[3].update(src_consts)

    return (best[0], best[1], len(best[3]), best[3])


# --------------------------------------------------------------------------
# State-graph extraction
# --------------------------------------------------------------------------

class _Block(object):
    __slots__ = ("state", "code_lines", "successors", "guard_conds")

    def __init__(self, state):
        self.state = state
        self.code_lines = []           # list of strings (real-work code)
        self.successors = []           # list of (state, condition_str_or_None)
        self.guard_conds = []          # optional inbound conditions

    def __repr__(self):
        return "Block(state=0x%x, code=%d lines, ->%s)" % (
            self.state & 0xFFFFFFFF,
            len(self.code_lines),
            [hex(s & 0xFFFFFFFF) for s, _ in self.successors],
        )


class _GraphBuilder(hr.ctree_visitor_t):
    """
    Second pass: build a state graph from the ctree.

    For every  `sv = K`  assignment we walk *up* the AST through the
    `parents()` chain and look for the nearest enclosing  `sv == X`  test
    that selects the THEN-branch we are currently inside. That gives us the
    precise "source state" for the transition. If no such enclosing
    equality exists we treat the assignment as an initial transition (one
    of the entry points of the dispatcher loop).

    This is robust against deeply nested  `sv > A ; sv > B ; sv == K`
    range-style dispatcher chains that the naive top-down approach misses.
    """

    def __init__(self, cfunc, sv_idx, var_consts=None):
        hr.ctree_visitor_t.__init__(self, hr.CV_PARENTS)
        self.cfunc = cfunc
        self.sv_idx = sv_idx
        self.blocks = OrderedDict()
        self._init_state = None
        self._pending = []
        self.all_states_seen = set()
        self._var_consts = var_consts or {}  # idx -> set of known consts

    # ---- helpers --------------------------------------------------------

    def _get(self, state):
        b = self.blocks.get(state)
        if b is None:
            b = _Block(state)
            self.blocks[state] = b
        return b

    def _expr_text(self, expr):
        try:
            cfunc_ref = self.cfunc.__ref__() if hasattr(self.cfunc, "__ref__") else self.cfunc
            return ida_lines.tag_remove(expr.print1(cfunc_ref))
        except Exception:
            return "<expr>"

    def _is_sv_eq_const(self, expr):
        """If `expr` is `sv == K` (either side), return K; else None."""
        if expr is None or expr.op != hr.cot_eq:
            return None
        for a, b in ((expr.x, expr.y), (expr.y, expr.x)):
            if _is_lvar_ref(a) and _lvar_index(a) == self.sv_idx and _is_const_int(b):
                return _const_int_value(b)
        return None

    def _path_constraints(self, parents):
        """
        Walk the parent chain of an `sv = K_target` site and collect every
        constraint on `sv` that must hold for us to be reachable.

        Constraints come from enclosing `if (sv <op> CONST)` tests — if we are
        in the THEN branch the test holds as-is; if we are in the ELSE branch
        the test is inverted (sv > K → sv <= K, sv == K → sv != K, etc.).
        Range constraints are tracked as numeric bounds; equality / non-
        equality lists are kept separately.

        Returns a tuple (gt, ge, lt, le, eq, ne) of ints/sets.
        """
        gt = None   # strictly-greater-than: sv > X  → max-seen X
        ge = None   # greater-or-equal:    sv >= X
        lt = None
        le = None
        eq = set()
        ne = set()

        def _tighten_low(x, strict):
            nonlocal gt, ge
            if strict:
                gt = x if gt is None else max(gt, x)
            else:
                ge = x if ge is None else max(ge, x)

        def _tighten_high(x, strict):
            nonlocal lt, le
            if strict:
                lt = x if lt is None else min(lt, x)
            else:
                le = x if le is None else min(le, x)

        for i in range(len(parents) - 1, -1, -1):
            parent = parents[i]
            if parent is None:
                continue
            if getattr(parent, "op", None) != hr.cit_if:
                continue
            specific = parent.to_specific_type if not callable(getattr(parent, "to_specific_type", None)) else parent.to_specific_type()
            cif = getattr(specific, "cif", None)
            if cif is None:
                continue
            t = cif.expr
            if t is None or not hasattr(t, "op"):
                continue
            # Determine whether we are in THEN or ELSE. SWIG returns fresh
            # Python wrappers each access, so `is` is useless — compare by
            # `obj_id` which encodes the underlying C++ object identity.
            child = parents[i + 1] if i + 1 < len(parents) else None
            child_id = getattr(child, "obj_id", -1)
            in_then = (child_id == getattr(cif.ithen, "obj_id", -2))
            in_else = (cif.ielse is not None and
                       child_id == getattr(cif.ielse, "obj_id", -2))
            if not in_then and not in_else:
                continue

            # Extract (op, K) only if test references sv against a constant.
            op = t.op
            k = None
            swap = False
            if _is_lvar_ref(t.x) and _lvar_index(t.x) == self.sv_idx and _is_const_int(t.y):
                k = _const_int_value(t.y)
            elif _is_lvar_ref(t.y) and _lvar_index(t.y) == self.sv_idx and _is_const_int(t.x):
                k = _const_int_value(t.x)
                swap = True
            if k is None:
                continue

            # When swapped (CONST <op> sv) the relation reverses.
            if swap:
                if   op == hr.cot_slt: op = hr.cot_sgt
                elif op == hr.cot_sgt: op = hr.cot_slt
                elif op == hr.cot_sle: op = hr.cot_sge
                elif op == hr.cot_sge: op = hr.cot_sle
                elif op == hr.cot_ult: op = hr.cot_ugt
                elif op == hr.cot_ugt: op = hr.cot_ult
                elif op == hr.cot_ule: op = hr.cot_uge
                elif op == hr.cot_uge: op = hr.cot_ule

            if in_else:
                # Invert the test for else-branch reachability.
                inv = {
                    hr.cot_eq: hr.cot_ne, hr.cot_ne: hr.cot_eq,
                    hr.cot_slt: hr.cot_sge, hr.cot_sge: hr.cot_slt,
                    hr.cot_sgt: hr.cot_sle, hr.cot_sle: hr.cot_sgt,
                    hr.cot_ult: hr.cot_uge, hr.cot_uge: hr.cot_ult,
                    hr.cot_ugt: hr.cot_ule, hr.cot_ule: hr.cot_ugt,
                }
                op = inv.get(op, op)

            if   op == hr.cot_eq:   eq.add(k)
            elif op == hr.cot_ne:   ne.add(k)
            elif op == hr.cot_sgt:  _tighten_low(k, strict=True)
            elif op == hr.cot_sge:  _tighten_low(k, strict=False)
            elif op == hr.cot_ugt:  _tighten_low(k, strict=True)
            elif op == hr.cot_uge:  _tighten_low(k, strict=False)
            elif op == hr.cot_slt:  _tighten_high(k, strict=True)
            elif op == hr.cot_sle:  _tighten_high(k, strict=False)
            elif op == hr.cot_ult:  _tighten_high(k, strict=True)
            elif op == hr.cot_ule:  _tighten_high(k, strict=False)
        return (gt, ge, lt, le, eq, ne)

    def _resolve_source_state(self, parents, known_states):
        """
        Given path constraints from `_path_constraints` and the universe of
        known state values, return the unique state value that satisfies all
        constraints. If none or many satisfy, return None.

        Treats state values as SIGNED 32-bit (matching how Hex-Rays prints
        them in the decompile).
        """
        gt, ge, lt, le, eq, ne = self._path_constraints(parents)

        def _s32(x):
            x &= 0xFFFFFFFF
            return x - 0x100000000 if x >= 0x80000000 else x

        # Equality wins outright.
        if len(eq) == 1:
            return next(iter(eq))
        candidates = []
        for k in known_states:
            ks = _s32(k)
            ok = True
            if gt is not None and not (ks >  _s32(gt)): ok = False
            if ge is not None and not (ks >= _s32(ge)): ok = False
            if lt is not None and not (ks <  _s32(lt)): ok = False
            if le is not None and not (ks <= _s32(le)): ok = False
            if eq and k not in eq: ok = False
            if ne and k in ne: ok = False
            if ok:
                candidates.append(k)
        if len(candidates) == 1:
            return candidates[0]
        return None

    # ---- AST visitor ----------------------------------------------------
    #
    # Two-phase design:
    #   Phase 1 (vocabulary): collect every `sv == K` and every `sv = K` we
    #     see. This gives us the universe of known state values.
    #   Phase 2 (edges): for each `sv = K_target` site, resolve the source
    #     state by walking parents → path constraints → filter known states.
    #
    # The visitor stores the assignment sites during phase 1, then loops
    # over them in phase 2 once the vocabulary is complete.

    # Phase flag — toggled by run() between vocab-only and edge-resolving.
    _PHASE_VOCAB = 0
    _PHASE_EDGES = 1

    def _resolve_rhs_consts(self, e):
        """Get set of possible constant values from RHS of assignment."""
        if _is_const_int(e):
            return {_const_int_value(e)}
        if _is_lvar_ref(e):
            src_idx = _lvar_index(e)
            return self._var_consts.get(src_idx, set())
        return set()

    def visit_expr(self, e):
        # Phase 1: vocabulary collection.
        if self._phase == self._PHASE_VOCAB:
            if e.op == hr.cot_asg and _is_lvar_ref(e.x) and \
                    _lvar_index(e.x) == self.sv_idx:
                for k in self._resolve_rhs_consts(e.y):
                    self.all_states_seen.add(k)
                    self._get(k)
                return 0
            if e.op in (hr.cot_eq, hr.cot_ne):
                for a, b in ((e.x, e.y), (e.y, e.x)):
                    if _is_lvar_ref(a) and _lvar_index(a) == self.sv_idx and _is_const_int(b):
                        self.all_states_seen.add(_const_int_value(b))
                        self._get(_const_int_value(b))
                        break
            return 0

        # Phase 2: resolve edges using the LIVE parent chain.
        if e.op == hr.cot_asg and _is_lvar_ref(e.x) and \
                _lvar_index(e.x) == self.sv_idx:
            targets = self._resolve_rhs_consts(e.y)
            if not targets:
                return 0
            parents = [self.parents.at(i) for i in range(self.parents.size())]
            source = self._resolve_source_state(parents, self.all_states_seen)
            for target_state in targets:
                if source is None:
                    if self._init_state is None:
                        self._init_state = target_state
                    self._get(_INIT_STATE_SENTINEL).successors.append(
                        (target_state, "init"))
                else:
                    self._get(source).successors.append((target_state, None))
        return 0

    def visit_insn(self, ins):
        return 0

    def run(self, body):
        self._phase = self._PHASE_VOCAB
        self.apply_to(body, None)
        self._phase = self._PHASE_EDGES
        self.apply_to(body, None)


_INIT_STATE_SENTINEL = 0x100000000  # outside any 32-bit state value


# --------------------------------------------------------------------------
# Linearisation
# --------------------------------------------------------------------------

def _linearise(blocks, init_state, header_lines, sv_name):
    """
    Walk the state graph in execution order starting from `init_state` and
    emit a flat C-like listing.  Cycles are broken by inserting `goto`
    labels.
    """
    out = []
    out.extend(header_lines)
    out.append("")
    out.append("// Reconstructed control flow")
    out.append("// State variable: %s" % sv_name)
    out.append("")

    visited = set()
    queue = [init_state] if init_state in blocks else list(blocks.keys())[:1]
    order = []

    while queue:
        s = queue.pop(0)
        if s is None or s in visited:
            continue
        visited.add(s)
        order.append(s)
        b = blocks.get(s)
        if not b:
            continue
        for succ, _ in b.successors:
            if succ not in visited:
                queue.append(succ)
        for missing in (s2 for s2 in blocks if s2 not in visited):
            queue.append(missing)
            break  # one at a time so we keep order

    init_label = "ENTRY"
    for s in order:
        b = blocks.get(s)
        is_init = (s == _INIT_STATE_SENTINEL)
        label = init_label if is_init else ("state_%08x" % (s & 0xFFFFFFFF))
        if b is None:
            out.append(label + ":")
            out.append("    return;  // synthesized terminal")
            out.append("")
            continue
        out.append(label + ":")
        for line in b.code_lines or ["    // <empty state block>"]:
            out.append("    " + line)
        if not b.successors:
            out.append("    return;  // terminal")
        elif len(b.successors) == 1:
            succ, _ = b.successors[0]
            out.append("    goto state_%08x;" % (succ & 0xFFFFFFFF))
        else:
            for idx, (succ, cond) in enumerate(b.successors):
                if is_init:
                    out.append("    goto state_%08x;  // entry edge" %
                               (succ & 0xFFFFFFFF))
                else:
                    kw = "if" if idx == 0 else "else if"
                    cond_s = cond if cond else "/* unresolved */"
                    out.append("    %s (%s) goto state_%08x;" %
                               (kw, cond_s, succ & 0xFFFFFFFF))
        out.append("")
    return "\n".join(out)


# --------------------------------------------------------------------------
# DOT graph export
# --------------------------------------------------------------------------

def _to_dot(funcname, blocks, init_state):
    lines = ["digraph %s_cff {" % funcname.replace("@", "_"),
             "  rankdir=TB;",
             "  node [shape=box, fontname=Menlo, fontsize=9];"]
    if init_state is not None:
        lines.append("  start [shape=ellipse, label=\"start\"];")
        lines.append("  start -> s%x;" % (init_state & 0xFFFFFFFF))
    for s, b in blocks.items():
        lbl = ("s%08x\\n%d lines" % (s & 0xFFFFFFFF, len(b.code_lines)))
        lines.append("  s%x [label=\"%s\"];" % (s & 0xFFFFFFFF, lbl))
        for succ, cond in b.successors:
            edge_lbl = (' [label="%s"]' % cond) if cond else ""
            lines.append("  s%x -> s%x%s;" % (
                s & 0xFFFFFFFF, succ & 0xFFFFFFFF, edge_lbl))
    lines.append("}")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Code-line extraction — text-based parser
# --------------------------------------------------------------------------

def _extract_block_bodies_text(decompiled_text, sv_name, blocks, state_values,
                               cfunc=None, sv_idx=None, var_consts=None):
    """
    Parse the decompiled text to extract code bodies for each state block.

    Uses brace-depth tracking and a constraint stack to determine which state
    is active at every point, including else-branches of `if (sv == K)` and
    `if (sv != K)` where K is implicit from range narrowing.
    """
    import re

    # Strip Hex-Rays address comments and clean up
    clean_text = re.sub(r'/\*0x[0-9a-fA-F]+\*/', '', decompiled_text)
    clean_text = re.sub(r'//.*$', '', clean_text, flags=re.MULTILINE)
    lines = clean_text.splitlines()
    sv_esc = re.escape(sv_name)

    re_sv_eq = re.compile(r'\b' + sv_esc + r'\s*==\s*(-?\d+|0x[0-9a-fA-F]+)\b')
    re_sv_ne = re.compile(r'\b' + sv_esc + r'\s*!=\s*(-?\d+|0x[0-9a-fA-F]+)\b')
    re_sv_gt = re.compile(r'\b' + sv_esc + r'\s*>\s*(-?\d+|0x[0-9a-fA-F]+)\b')
    re_sv_lt = re.compile(r'\b' + sv_esc + r'\s*<\s*(-?\d+|0x[0-9a-fA-F]+)\b')
    re_sv_assign = re.compile(r'\b' + sv_esc + r'\s*=\s*(-?\d+|0x[0-9a-fA-F]+)\s*;')
    re_sv_any_ref = re.compile(r'\b' + sv_esc + r'\s*[><=!]=?\s*')

    def _pi(s):
        s = s.strip()
        return int(s, 16) if s.startswith(('0x', '0X')) else int(s)

    def _s32(v):
        v &= 0xFFFFFFFF
        return v - 0x100000000 if v >= 0x80000000 else v

    def _u32(v):
        return v & 0xFFFFFFFF

    all_states = set(_u32(v) for v in state_values)

    # =====================================================================
    #  _BodyConstraintExtractor: ctree visitor defined here for both passes
    # =====================================================================
    import ida_lines

    class _BodyConstraintExtractor(hr.ctree_visitor_t):
        def __init__(self, cfunc_, sv_idx_, blocks_, all_s, var_consts_):
            hr.ctree_visitor_t.__init__(self, hr.CV_PARENTS)
            self.cfunc = cfunc_
            self.sv_idx = sv_idx_
            self.blocks = blocks_
            self.all_states = set(all_s)
            self.var_consts = var_consts_

        def _is_sv_ref(self, e):
            return e is not None and e.op == hr.cot_var and e.v.idx == self.sv_idx

        def _is_num(self, e):
            return e is not None and e.op == hr.cot_num

        def _resolve_state(self):
            possible = set(self.all_states)
            n = self.parents.size()
            for pi in range(n):
                item = self.parents.at(pi)
                if not hasattr(item, 'op'):
                    continue
                specific = (item.to_specific_type() if callable(
                    getattr(item, "to_specific_type", None)) else
                    getattr(item, "to_specific_type", None))
                if specific is None:
                    continue

                test = None
                in_then = False
                in_else = False

                if item.op == hr.cit_if:
                    cif = getattr(specific, "cif", None)
                    if cif is None:
                        continue
                    test = cif.expr
                    child = self.parents.at(pi + 1) if pi + 1 < n else None
                    if child is None:
                        continue
                    cid = getattr(child, 'obj_id', -1)
                    in_then = (cid == getattr(cif.ithen, 'obj_id', -2))
                    in_else = (cif.ielse is not None and
                               cid == getattr(cif.ielse, 'obj_id', -2))
                elif item.op == hr.cit_while:
                    cw = getattr(specific, "cwhile", None)
                    if cw is None:
                        continue
                    test = cw.expr
                    in_then = True
                elif item.op == hr.cit_for:
                    cf = getattr(specific, "cfor", None)
                    if cf is None:
                        continue
                    test = cf.expr
                    in_then = True
                else:
                    continue

                if test is None or not hasattr(test, 'op'):
                    continue
                if not in_then and not in_else:
                    continue

                k = None
                op = test.op
                swap = False
                if self._is_sv_ref(test.x) and self._is_num(test.y):
                    k = test.y.numval()
                elif self._is_sv_ref(test.y) and self._is_num(test.x):
                    k = test.x.numval()
                    swap = True
                if k is None:
                    continue

                if swap:
                    flip = {hr.cot_slt: hr.cot_sgt, hr.cot_sgt: hr.cot_slt,
                            hr.cot_sle: hr.cot_sge, hr.cot_sge: hr.cot_sle,
                            hr.cot_ult: hr.cot_ugt, hr.cot_ugt: hr.cot_ult,
                            hr.cot_ule: hr.cot_uge, hr.cot_uge: hr.cot_ule}
                    op = flip.get(op, op)
                if in_else:
                    inv = {hr.cot_eq: hr.cot_ne, hr.cot_ne: hr.cot_eq,
                           hr.cot_slt: hr.cot_sge, hr.cot_sge: hr.cot_slt,
                           hr.cot_sgt: hr.cot_sle, hr.cot_sle: hr.cot_sgt,
                           hr.cot_ult: hr.cot_uge, hr.cot_uge: hr.cot_ult,
                           hr.cot_ugt: hr.cot_ule, hr.cot_ule: hr.cot_ugt}
                    op = inv.get(op, op)

                def _s(v):
                    v &= 0xFFFFFFFF
                    return v - 0x100000000 if v >= 0x80000000 else v

                if   op == hr.cot_eq:  possible &= {k}
                elif op == hr.cot_ne:  possible -= {k}
                elif op == hr.cot_sgt: possible = {s for s in possible if _s(s) > _s(k)}
                elif op == hr.cot_sge: possible = {s for s in possible if _s(s) >= _s(k)}
                elif op == hr.cot_slt: possible = {s for s in possible if _s(s) < _s(k)}
                elif op == hr.cot_sle: possible = {s for s in possible if _s(s) <= _s(k)}

            return possible

        def visit_insn(self, ins):
            if ins.op in (hr.cit_expr, hr.cit_return, hr.cit_goto):
                if ins.op == hr.cit_expr:
                    e = ins.cexpr
                    if e.op == hr.cot_asg and self._is_sv_ref(e.x):
                        return 0
                possible = self._resolve_state()
                if len(possible) == 1:
                    s = next(iter(possible))
                    blk = self.blocks.get(s)
                    if blk is not None:
                        try:
                            txt = ida_lines.tag_remove(ins.print1(self.cfunc))
                        except Exception:
                            txt = ""
                        txt = txt.strip()
                        if txt and txt not in ('{', '}', 'break;', 'continue;'):
                            blk.code_lines.append(txt)
            return 0

    # =====================================================================
    #  Pass 1: text parser (bulk code blocks, best readability)
    # =====================================================================
    def _is_sv_boilerplate(line):
        if line in ('break;', 'continue;', '{', '}', 'else'):
            return True
        if line.startswith(('while ( 1 )', 'while ( %s' % sv_name,
                           'for ( %s' % sv_name)):
            return True
        if line.startswith('goto LABEL'):
            return True
        if re_sv_assign.search(line):
            return True
        if re_sv_any_ref.search(line) and '=' in line and '==' not in line and '!=' not in line:
            stripped = line.strip().rstrip(';').strip()
            if stripped.startswith(sv_name + ' =') or stripped.startswith(sv_name + '='):
                return True
        return False

    current_state = None
    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        if _is_sv_boilerplate(line):
            continue
        m_eq = re_sv_eq.search(line)
        if m_eq and ('if' in line or 'while' in line):
            k = _u32(_pi(m_eq.group(1)))
            if k in all_states:
                current_state = k
                continue
        m_ne = re_sv_ne.search(line)
        if m_ne and 'if' in line:
            k = _u32(_pi(m_ne.group(1)))
            if k in all_states:
                rest = line.split(')')[-1].strip() if ')' in line else ''
                if rest in ('break;', 'continue;', ''):
                    current_state = k
                continue
        m_gt = re_sv_gt.search(line)
        m_lt = re_sv_lt.search(line)
        if (m_gt or m_lt) and ('if' in line or 'while' in line):
            continue
        if current_state is not None:
            blk = blocks.get(current_state)
            if blk is not None:
                blk.code_lines.append(line)

    # =====================================================================
    #  Pass 2: ctree constraint propagation for remaining empty blocks
    # =====================================================================
    empty_states = {s for s, b in blocks.items() if not b.code_lines}
    if cfunc is not None and sv_idx is not None and empty_states:
        vc = var_consts if var_consts else {}
        empty_blocks = {s: blocks[s] for s in empty_states if s in blocks}
        ext = _BodyConstraintExtractor(cfunc, sv_idx, empty_blocks, all_states, vc)
        ext.apply_to(cfunc.body, None)


# --------------------------------------------------------------------------
# Chain folding
# --------------------------------------------------------------------------

def _fold_chains(blocks):
    """
    Merge linear chains: if A's only successor is B and B's only predecessor
    is A, merge B's code into A and adopt B's successors.
    """
    pred_count = defaultdict(int)
    for s, b in blocks.items():
        for succ, _ in b.successors:
            pred_count[succ] += 1

    changed = True
    while changed:
        changed = False
        for s, b in list(blocks.items()):
            if len(b.successors) != 1:
                continue
            succ_state, _ = b.successors[0]
            if succ_state == s or succ_state == _INIT_STATE_SENTINEL:
                continue
            succ_blk = blocks.get(succ_state)
            if succ_blk is None:
                continue
            if pred_count.get(succ_state, 0) != 1:
                continue
            b.code_lines.extend(succ_blk.code_lines)
            b.successors = succ_blk.successors
            del blocks[succ_state]
            for ns, _ in succ_blk.successors:
                pass  # pred_count stays valid since we replaced
            changed = True
            break


# --------------------------------------------------------------------------
# CFF detection
# --------------------------------------------------------------------------

def detect_cff_functions(min_score=8, max_funcs=500):
    """
    Scan functions and return those likely using CFF.
    Returns list of (ea, name, score, distinct_states).
    """
    results = []
    count = 0
    for ea in idautils.Functions():
        count += 1
        if count > max_funcs * 10:
            break
        try:
            cfunc = hr.decompile(ea)
            if cfunc is None:
                continue
        except Exception:
            continue
        sv = _find_state_var(cfunc)
        if sv and sv[1] >= min_score:
            name = ida_funcs.get_func_name(ea)
            results.append((ea, name, sv[1], sv[2]))
    results.sort(key=lambda x: -x[2])
    return results


# --------------------------------------------------------------------------
# Public entry points
# --------------------------------------------------------------------------

def deob_cff(ea=None, out_dir="/tmp", emit_dot=True, quiet=False):
    """Deobfuscate the function containing `ea` (default: current cursor)."""
    if ea is None:
        ea = idc.here()
    func = ida_funcs.get_func(ea)
    if not func:
        print("[deob_cff] no function at 0x%x" % ea)
        return None
    func_ea = func.start_ea
    func_name = ida_funcs.get_func_name(func_ea)

    if not hr.init_hexrays_plugin():
        print("[deob_cff] Hex-Rays decompiler not available")
        return None

    try:
        cfunc = hr.decompile(func_ea)
    except hr.DecompilationFailure as e:
        print("[deob_cff] decompile failed for %s: %s" % (func_name, e))
        return None
    if cfunc is None:
        print("[deob_cff] decompile returned None for %s" % func_name)
        return None

    sv = _find_state_var(cfunc)
    if not sv:
        print("[deob_cff] no state variable found in %s — not CFF?" % func_name)
        return None
    sv_idx, score, distinct, values = sv
    sv_name = cfunc.lvars[sv_idx].name

    print("[deob_cff] %s: state var = %s "
          "(score=%d, %d distinct values)" % (func_name, sv_name, score, distinct))

    # Re-run scorer to get var_consts for indirect state propagation
    scorer = _StateVarScorer()
    scorer.apply_to(cfunc.body, None)

    gb = _GraphBuilder(cfunc, sv_idx, var_consts=dict(scorer.var_consts))
    gb.run(cfunc.body)

    # Compute indirect state values via copy propagation
    all_states = set(values)
    var_consts = dict(scorer.var_consts)
    for dst, src in scorer.var_copies:
        if dst == sv_idx:
            all_states |= var_consts.get(src, set())

    # Extract bodies from decompiled text (with ctree fallback)
    try:
        decompiled_text = str(cfunc)
    except Exception:
        decompiled_text = ""
    _extract_block_bodies_text(decompiled_text, sv_name, gb.blocks, all_states,
                               cfunc=cfunc, sv_idx=sv_idx, var_consts=var_consts)

    if not gb.blocks:
        print("[deob_cff] %s: graph empty -- bailing" % func_name)
        return None

    # Fold linear chains: A->B->C where B has 1 pred and 1 succ
    _fold_chains(gb.blocks)

    populated = sum(1 for b in gb.blocks.values() if b.code_lines)
    print("[deob_cff] %s: %d states, %d with code bodies" %
          (func_name, len(gb.blocks), populated))

    header = [
        "// Deobfuscated by deobfuscate_cff.py",
        "// Function: %s @ 0x%x" % (func_name, func_ea),
        "// State variable: %s" % sv_name,
        "// %d states, init=%s" % (
            len(gb.blocks),
            ("0x%08x" % (gb._init_state & 0xFFFFFFFF)) if gb._init_state is not None else "?"),
    ]

    listing = _linearise(gb.blocks, gb._init_state, header, sv_name)
    out_c = os.path.join(out_dir, "cff_%s.c" % func_name)
    with open(out_c, "w") as f:
        f.write(listing)
    print("[deob_cff] wrote %s" % out_c)
    if not quiet:
        # also print into IDA's output window
        for line in listing.splitlines():
            print(line)

    if emit_dot:
        dot = _to_dot(func_name, gb.blocks, gb._init_state)
        out_dot = os.path.join(out_dir, "cff_%s.dot" % func_name)
        with open(out_dot, "w") as f:
            f.write(dot)
        print("[deob_cff] wrote %s (render via `dot -Tpng %s -o %s.png`)" %
              (out_dot, out_dot, out_dot))

    return gb.blocks


def deob_cff_all_appdome(start=None, end=None, out_dir="/tmp/cff_batch"):
    """Batch-deobfuscate every named function in [start, end]."""
    os.makedirs(out_dir, exist_ok=True)
    start = start if start is not None else idaapi.get_imagebase()
    end = end if end is not None else idc.get_inf_attr(idc.INF_OMAX_EA)
    n = 0
    for ea in idautils.Functions(start, end):
        try:
            if deob_cff(ea, out_dir=out_dir, emit_dot=False, quiet=True) is not None:
                n += 1
        except Exception as e:
            print("[deob_cff] %s skipped: %s" % (ida_funcs.get_func_name(ea), e))
    print("[deob_cff] batch done: %d functions deobfuscated, output in %s" %
          (n, out_dir))


if __name__ == "__main__":
    # If executed from `idaapi.run_python_file` with no args, do nothing —
    # the user is expected to call `deob_cff(EA)` interactively.
    print("[deob_cff] loaded. Call `deob_cff(EA)` or `deob_cff_all_appdome()`.")
