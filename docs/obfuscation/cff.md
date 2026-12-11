# Control-flow flattening (6.2x) — binary-level unflattening

Command: `adtool deflat` ([tools/appdome/README.md](../../tools/appdome/README.md)). It combines the
unflattener, the whole-function dataflow pass, the function splitter, the differential tester and the
baseline builder described below.

**v2** adds whole-function forward constant propagation (step 3a). Both 6.27 builds are 100 %
verified after the exclusion loop: 8ballpool **3 483 functions / 54 246 transitions**, oxide
**4 203 / 73 645**. The patched 8ballpool reproduces all 1 088 strings and 950 selectors exactly when
the string emulator is run on it. **v2.1 (current)** ([four fixes](#v21--fixes-found-on-marriott-62610882)) brings 6.26.10882 (Marriott) from the v1
result (604 / 5 169) to **1 383 functions / 24 078 transitions**, all verified, and 8ballpool to
3 505 / 55 067. Further improvements are in progress.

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
| 6.26.10882 | 1 384 | **1 383** (1 excluded) | **24 078** | 4 008 | v2.1 |
| 6.26.10882 (old) | 822 | 604 | 5 169 | 4 722 | v1 |
| 6.27.1 | 3 492 | **3 483** (100 %) | **54 246** | 515 | v2 |
| 6.27.1 | 3 512 | 3 505 (5 excluded) | 55 067 | 524 | v2.1 |
| 6.27.12320 | 4 230 | **4 203** (100 %) | **73 645** | 1 285 | v2 |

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

Running the tool, including the IDA step with the split function list: [tools/appdome/README.md](../../tools/appdome/README.md).
