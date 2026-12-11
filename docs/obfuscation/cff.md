# Control-flow flattening (6.2x) — binary-level unflattening

Command: `adtool deflat` ([tools/appdome/README.md](../../tools/appdome/README.md)). It combines the
unflattener, the whole-function dataflow pass, the function splitter, the differential tester and the
baseline builder described below.

**v3 (final)** ([fixes](#v3--final)) unflattens and verifies 8ballpool 6.27.1 **4 559 functions /
63 854 transitions**, oxide 6.27.12320 **5 017 / 82 806** and Marriott 6.26.10882 **2 165 / 38 416**;
difftest passes 100 % after the exclusion loop, and the string and selector decryptors produce
byte-identical output on all three patched binaries. Earlier steps: **v2** added whole-function forward
constant propagation (step 3a); **v2.1** added [four fixes](#v21--fixes-found-on-marriott-62610882)
found on Marriott.

## Why a binary patcher, not a decompiler plugin

The Hex-Rays microcode deflattener used for 5.26/6.26
([`tools/legacy/cff_deflat.py`](../../tools/legacy/cff_deflat.py)) assumes a clean
dispatcher. In 6.27 it produces wrong code without any warning (`ad_str_decrypt` turns into
`__noreturn` with an infinite loop). Patching the binary instead has three advantages:

* the output is an ordinary Mach-O, so IDA, Ghidra and Binary Ninja all benefit;
* every patched function can be **verified by execution** against the original;
* failures are local: an unresolved transition keeps going through the original dispatcher,
  which is still present.

## Dispatcher shape before and after

```mermaid
flowchart LR
    subgraph BEFORE["Flattened"]
        direction TB
        E1["entry: state = C0"] --> D{"dispatcher:<br/>compare tree or jump table on state"}
        D -- "C0" --> B1["block A; state = C1"]
        D -- "C1" --> B2["block B; state = csel(C2, C3)"]
        D -- "C2" --> B3["block C; return"]
        D -- "C3" --> B4["block D; state = C2"]
        B1 --> D
        B2 --> D
        B4 --> D
    end
    subgraph AFTER["Unflattened"]
        direction TB
        E2["entry"] --> T0["trampoline: replay side effects"] --> A1["block A"]
        A1 --> T1["trampoline"] --> A2["block B"]
        A2 -- "b.cond" --> T2["trampoline"] --> A3["block C; return"]
        A2 -- "else" --> T3["trampoline"] --> A4["block D"]
        A4 --> T4["trampoline"] --> A3
        A2 -. "unresolved value" .-> D2{"original dispatcher (kept)"}
    end
```

## Pipeline

```mermaid
flowchart TD
    IN["libloader (decrypted, thin arm64) + function list"] --> SPLIT["split merged IDA ranges"]
    SPLIT --> DF["dataflow: constant propagation per function"]
    DF --> FIND["find dispatchers and state register"]
    FIND --> RES["resolve state to body by emulation"]
    RES --> PATCH["rewrite transitions, emit trampolines into __CFF"]
    PATCH --> NULL["baseline: original rewritten by LIEF with an empty __CFF"]
    NULL --> DT{"difftest each patched function:<br/>3 input sets, memory writes + return value equal?"}
    DT -- "all pass" --> OUT["patched Mach-O + function list for IDA"]
    DT -- "some differ" --> EX["exclude differing functions"] --> PATCH
```

## Algorithm

For every function:

1. **Find dispatchers.** A candidate head is the most frequent `b` target. Its *first
   instruction that reads the state register* must be `cmp/sub/add/tst/eor/and`, which rejects
   shared `csel` tails that look like heads. The state register is the one most often written
   right before `b head`.
2. **Constant environment.** Simulate the entry→head path (`mov/movk/add/sub/orr/eor/and/adr/adrp`,
   calls clobber x0–x18 and x30), then keep registers that are never rewritten inside the loop
   region, *except by re-materialising the same constant*. Stack slots that hold a single
   constant become constants too.
3. **Resolve state → body** with Unicorn: start at the head with `state = v` and classify each
   executed instruction:
   * reads a value derived from the state, and nothing "dirty" → dispatcher;
   * reads nothing, or only constants / clean temporaries → *pending*;
   * frame loads/stores and register shuffles → pending side effects, with outputs marked dirty;
   * anything else (calls, non-frame stores, data-dependent branches) → the body starts at the
     first pending instruction.

   The result is `(body_address, side_effects)`. Side effects are the spills and moves the
   dispatcher performs on every pass, plus concrete values of dispatcher temporaries that are
   live in the body (`w8` often still holds the last compared constant).
3a. **Dataflow (v2).** Whole-function constant propagation over the CFG: registers are
   tracked as full constant / low-32 constant / stack-relative pointer / small value set (state
   registers and `csel` feeders); stack slots with escape analysis; calls clobber x0–x18, x30, flags and
   escaped slots; no-return imports (`___stack_chk_fail`, …) end blocks; compare refinement on edges
   and pruning of known branches (dead code is not "unknown"); jump tables decoded from the bounds
   check / mask / value set; register and flag liveness. The dispatcher environment, the start state
   of every site and chain, and the entry emulation all come from this analysis (the v1 seed
   heuristic, which could patch from wrong values, is disabled). Example: in `ad_import_resolve`
   `0x4723CC`, `w1 = 0x5E3349F2` is now known to be constant at the dispatcher.
   Functions that IDA merged are split first (a cut before a prologue that follows an
   unconditional terminator, when no branch crosses the cut): 8ballpool 3 333 + 206, oxide 3 930 + 336.
4. **Rewrite transitions.**
   * `…; set state; b head` → `…; b trampoline`. The trampoline in a new `__CFF` segment replays
     the side effects and jumps to the body.
   * `csel/csinc/cinc/cset … ; b head` → `b.cond`/`b` via a trampoline. The condition comes from
     the raw encoding, **not** capstone's alias (`cinc` reports the inverted condition).
   * Shared tails: `P: …; b X` / fall-through into `X`, where `X` is a straight-line chain to
     `b head`. The whole chain is duplicated into P's trampoline.
   * Second pass: if a block is reachable from exactly one state, that state (and the dispatcher
     temporaries) are seeded, unless the path to the block overwrites them.
   * Regions never span a branch target, including body starts found by resolution; jump-table
     targets are protected.
   * **Compare chains (v2)**: if a site can reach ≤ 8 known next-state values, it is rewritten as a small
     compare chain; unknown values still go to the original dispatcher.
5. **Verify.** The differential tester runs the original and the patched
   function side by side (3 random input sets, calls stubbed deterministically, compared on
   memory-write sequence and return value). Any function that differs is excluded, and the loop
   repeats until everything passes. The baseline is the original rewritten by LIEF *with an empty
   `__CFF` segment*, because some functions read the Mach-O header.

## Using the output in IDA

The patched binary needs one post-processing step, otherwise IDA treats jumps into `__CFF` as
tail calls (`JUMPOUT(...)`): apply the IDA configuration produced by `adtool deflat`
([tools/appdome/README.md](../../tools/appdome/README.md)). It:

* marks `__CFF` as code and attaches each trampoline to its owner as a function tail;
* deletes functions that IDA invented inside the original bounds and re-creates the owner;
* patches the decrypted `__DATA` pool into the database;
* names the import stubs, comments every string and selector call site, and names known
  functions.

## Results

| Build | functions analysed | patched & verified | transitions rewritten | unhandled sites | version |
|---|---|---|---|---|---|
| 6.26.10882 | 2 173 | **2 165** (2 excluded) | **38 416** | 1 566 | **v3** |
| 6.27.1 | 4 564 | **4 559** (7 excluded) | **63 854** | 180 | **v3** |
| 6.27.12320 | 5 024 | **5 017** (6 excluded) | **82 806** | 258 | **v3** |
| 6.26.10882 | 1 384 | 1 383 (1 excluded) | 24 078 | 4 008 | v2.1 |
| 6.26.10882 (old) | 822 | 604 | 5 169 | 4 722 | v1 |
| 6.27.1 | 3 492 | 3 483 (100 %) | 54 246 | 515 | v2 |
| 6.27.1 | 3 512 | 3 505 (5 excluded) | 55 067 | 524 | v2.1 |
| 6.27.12320 | 4 230 | 4 203 (100 %) | 73 645 | 1 285 | v2 |

v1 → v2 on the same binaries:

| | 8ballpool v1 | v2 | oxide v1 | v2 |
|---|---|---|---|---|
| CFF functions analysed | 3 345 | 3 492 | 3 962 | 4 230 |
| patched (round 1) | 3 245 | 3 488 | 3 787 | 4 208 |
| difftest failures (round 1) | 37 | 5 | 50 | 5 |
| patched + verified | 3 208 | 3 483 | 3 746 | 4 203 |
| transitions rewritten | 43 432 | 54 246 (+25 %) | 58 185 | 73 645 (+27 %) |
| unhandled sites | 7 008 | 515 (−93 %) | 11 928 | 1 285 (−89 %) |

Counts grow because merged IDA ranges are split. With the new behaviour switched off
(`CFF_NOFLOW=1`) v2 reproduces the v1 output exactly. The old oxide baseline was measured with a
difftest bug (cave base hard-coded); fixed v1 = 3 737 / 58 004. v2 is ~3× slower (≈ 200 s per pass on
8ballpool, 300 s on oxide).

Remaining failure classes (8ballpool / oxide): unresolved next state 368 / 561 (data-dependent, from
memory, or > 8 values), emulation loops back to the dispatcher 98 / 502, no room for a conditional
branch 30 / 159, step limit 17 / 44, target == entry 2 / 19 (covered by another patch, not failures:
534 / 2 428). Emulation faults, overlapping patches and clobbered flags dropped to 0.

Bugs fixed in v2 (several pre-existing): side-effect registers materialised with wrong values
(x28 clobber); saved registers replayed only from the body-start snapshot and x29/x30 never
materialised; flags set by the dispatcher and read by the body are now restored
(`cmp xzr,xzr; ccmp xzr,xzr,#nzcv,ne`); fp/lr spills recognised; jump-table loads with unknown base;
`ldp w8,w9,[sp]` dropped from a region (lost `w9`).

Excluded functions are difftest artefacts, not wrong patches: 8ballpool `0x3A3B30`, `0x3A4890` (hardware
timer), `0xA5324`, `0x23F1B8`, `0x240BB4` (read their own patched code); oxide `0x4897F8` (timer),
`0x9C61C`, `0x9C77C` (read the rewritten header), `0xC3A48`, `0x28A574`. 6 of 7 oxide exclusions pass
when patched in isolation. With 5 seeds, 5 more 8ballpool diffs come from random pointers into the
patch area; with `AD_NULL_CAVE=copy` (cave bytes copied into the baseline) all 3 483 pass.

Before/after on selected 6.27.1 functions (v1, Hex-Rays comparisons against state constants):

| Function | before | after |
|---|---|---|
| `0x76A4` | 168 | **0** |
| `0x9DF0` | 244 | 7 |
| `ad_str_decrypt` `0x301E18` | 52 | 5 |
| `0xAEA0` | 45 | 7 |
| `ad_import_resolve` `0x4723CC` | 43 | 21* |

\* v1: a few "bodies" were dispatcher compares against `w1`, constant only flow-sensitively. v2's
dataflow resolves this.

## v2.1 — fixes found on Marriott 6.26.10882

Running v2 on Marriott exposed four patterns that the 6.27 builds rarely use. Each fix has an
environment switch that restores the v2 behaviour (`=1` disables the fix):

| Switch | Fix |
|---|---|
| `CFF_NOHEADMOV` | A `mov` that only **copies** the state register at the dispatcher head (e.g. `mov w9, w8` before the compare) no longer disqualifies the head; it is skipped when looking for the first state-reading instruction. |
| `CFF_NOX30` | `x30` (and `x29`) are part of the constant environment. Unicorn's register IDs for x29/x30 are not contiguous with x0–x28; v2 dropped them (`r < 29`) and could emulate a dispatcher with a wrong `x30`. `x30` is now tracked, seeded and snapshotted with the correct IDs. |
| `CFF_NOISLAND` | An undecodable `br` in a code island that is not reachable from the function entry (e.g. a block-invoke or tail-calling stub placed after a no-return call inside the same IDA range) is treated as leaving the function, instead of blocking the dataflow for the whole function (dataflow pass). |
| `CFF_NOGUARD` | **Guarded transitions**: `csel wState, wX, wState, cond; …; b head` (state kept when `!cond`) where `wX` has a known value set. Rewritten as a guard on `cond` (not taken → original dispatcher) followed by a compare chain over the value set of `wX`. Only plain 32-bit `csel` with no later write to the state register or flags. |

Other switches (unchanged from v2): `CFF_NOFLOW` (v1 behaviour), `CFF_SEED`, `CFF_NOFAULTSTOP`,
`CFF_NOENTRY`, `CFF_NOCANON`, `CFF_NOSNAP`, `CFF_NOENTRYENV`, `CFF_NOJTCLEAN`, `CFF_NOMULTI`,
`CFF_NOLEAVE`, `CFF_NOKEEPFIX`, `CFF_NOVSET`, `CFF_UNBOUNDED_SCAN`, `CFF_DBG`.

Results with v2.1 (same exclusion loop and verification as v2):

| | Marriott v1 | Marriott v2.1 | 8ballpool v2 | 8ballpool v2.1 |
|---|---|---|---|---|
| CFF functions analysed | 822 | 1 384 | 3 492 | 3 512 |
| patched + verified | 604 | **1 383** | 3 483 | 3 505 |
| transitions rewritten | 5 169 | **24 078** (×4.7) | 54 246 | 55 067 |
| excluded after difftest | — | 1 | 5 | 5 |

Marriott was run on the IDA function list without the 65 535 import-redirection trampolines; functions are
split as in v2. The one exclusion, `0x39A6E8`, reads `cntvct_el0` (hardware timer), so the difftest
is non-deterministic; it passes with the timer pinned. All 1 383 functions also pass 10 extra seeds
(3–12) with `AD_NULL_CAVE=copy`. Running the string emulator on the patched Marriott binary reproduces
all 1 155 strings (`0x207718`) and 4 502 selectors (`0x20A26C`) exactly. The `__CFF` segment is
1.19 MB at `0xDA8000`. 8ballpool v2.1 exclusions: `0xA5324`, `0x23F1B8`, `0x240BB4` (read their own
patched code), `0x3A3B30`, `0x3A4890` (timer). Oxide has not been re-run with v2.1.

Remaining Marriott failure classes (4 008 unhandled sites, 129 more covered by another patch):
unresolved next state 2 612 (data-dependent or loaded from memory), emulation returns to the head
1 360, no room for a conditional branch 18, failure at the function start 18. Marriott's 6.26
dispatchers keep much more state in memory than 6.27, which is why its unresolved share is higher.

## v3 — final

v3 merges the v2.1 fixes and adds the dataflow and patching fixes below. Each can be disabled with
`CFF3_NO<NAME>=1` (e.g. `CFF3_NOMULTIC=1`); the v2 / v2.1 switches above still apply.

| Fix | Layer | What it does |
|---|---|---|
| `JTMOV` | dataflow | jump tables whose index arrives through `mov wI, wS` or is bounded in a predecessor; indirect tail calls (`br` after the epilogue, or of a loaded pointer) are function exits |
| `OPTBR` | dataflow | optimistic jump tables: an undecodable `br` no longer pollutes every block unless it stays undecodable |
| `DEADROOT` | dataflow | blocks without predecessors that only move constants and branch ("orphan shells") are dead; hidden function entries (a prologue after a terminator) are roots with a fresh frame. Fixes a v2 unsoundness (entry `0x1EFD9C` received `x5 = 0` from a stub) |
| `SSLOT` / `VMEM` | dataflow | frame slots that feed the state register survive calls and escapes and may hold value sets |
| `BITSET` | dataflow | value sets for `and #mask`, `ubfx`, `lsr #31` of unknown data (state = `c ^ bit`) |
| `VSPLIT` | dataflow | per-target refinement of dispatcher jump-table edges: each target sees only its own states; constant-index tables decode to one entry |
| `VTRANS` | dataflow | value-set registers include transitive x-register copies of the state |
| `MULTIC` | patcher | path splitting: shared merge tails (`cmp w8,w10; csel w8,w9,w8,eq`) are duplicated per predecessor into the cave, followed by a compare chain over the resulting small value set |
| `CLOSED` | patcher | a compare chain over a complete (sound) value set ends in an unconditional branch, with no fallback to the dispatcher |
| `MULTI_MAX` | patcher | maximum value-set size for compare chains raised from 8 to 16 |
| `ROOM1` | patcher | a `csel` site with room for only one instruction goes through a cave trampoline (no-room failures → 0); `b.cond` range is checked |
| `REDISP` | patcher | two-hop dispatch: the dispatcher re-sets the state from constants and loops back to the head |
| `SEEDV` | patcher | nested dispatcher that derives the next state from another register with a small value set: compare chain on that register |
| `XVOTE` | detection | dispatcher detection counts x-register state moves and back-edge `b.cond`; finds Marriott dispatchers with fewer than three `b head` (e.g. the Frida status reporter, `ad_sys_exit`, the one-shot root-check reporter) |

Also: sites in blocks that the dataflow proves unreachable are reported as covered, and the Unicorn
register-ID bug for x29 / x30 is fixed in the difftest as well.

**Before / after** (v2 for the 6.27 builds, v2.1 for Marriott → v3):

| | 8ballpool v2 | v3 | oxide v2 | v3 | Marriott v2.1 | v3 |
|---|---|---|---|---|---|---|
| CFF functions analysed | 3 492 | 4 564 | 4 230 | 5 024 | 1 384 | 2 173 |
| patched + verified | 3 483 | **4 559** | 4 203 | **5 017** | 1 383 | **2 165** |
| transitions rewritten | 54 246 | **63 854** | 73 645 | **82 806** | 24 078 | **38 416** |
| real unresolved sites | 515 | **180** | 1 285 | **258** | 4 008 | **1 566** |
| — unresolved next state (dataflow) | 368 | 131 | 561 | 135 | 2 612 | 1 169 |
| — returns to the dispatcher head | 98 | 43 | 502 | 122 | 1 360 | 391 |
| — no room for a branch | 30 | 0 | 159 | 0 | 18 | 0 |
| — step limit (> 600) | 17 | 1 | 44 | 1 | 0 | 0 |
| — target == function start | 2 | 5 | 19 | 0 | 18 | 6 |

(The v2.1 fixes alone gave 8ballpool 3 505 / 55 067; they are included in v3.)

**Verification.** Difftest with 3 seeds after the exclusion loop: 4 559 / 4 559, 5 017 / 5 017,
2 165 / 2 165 (100 %). Excluded functions are left original:

| Build | Excluded | Reason |
|---|---|---|
| 6.27.1 | `0x9E090`, `0x9E294`, `0xA5324`, `0x23F1B8`, `0x240BB4`, `0x3A3B30`, `0x3A4890` | hardware timer, or reads its own patched code / the patch area through random pointers (`0x9E090` and `0x9E294` pass when patched alone) |
| 6.27.12320 | `0x9C61C`, `0x9C77C`, `0xB0990`, `0xC3A48`, `0x28A574`, `0x4897F8` | hardware timer, or reads the rewritten header / its own patched code |
| 6.26.10882 | `0x22E8A4`, `0x39A6E8` | hardware timer (`0x39A6E8` reads `cntvct_el0`) or reads patched code |

The string and selector decryptors, emulated on the v3 binaries, reproduce the reference output byte for
byte: 8ballpool 1 088 strings + 950 selectors, oxide 1 791 + 3 503, Marriott 1 155 (`0x207718`) +
4 502 (`0x20A26C`). `__CFF` segments: 8ballpool `0x6D0000`, oxide `0xF84000`, Marriott `0xDA8000`.

**Remaining sites** (not CFF transitions that v3 can prove; they keep going through the original
dispatcher):

* `csel` of non-constant operands (a phi of unknown values): 8ballpool 53, oxide 51, Marriott 837;
* returns to the dispatcher head with a non-constant derived state: 41 / 122 / 391;
* value sets larger than 16;
* state copied or computed from non-constant registers;
* state loaded from object memory — real switch loops, not CFF (e.g. 8ballpool `0x146AE4`, head
  `0x14705C`, is a genuine record-type switch);
* frame slots that cannot be proven constant.

Running the tool, including the IDA step with the split function list: [tools/appdome/README.md](../../tools/appdome/README.md).
