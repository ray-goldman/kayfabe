# Lua Source Checks Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add bounded Lua findings for untrusted code, command, and SQL execution while reporting partial coverage honestly.

**Architecture:** A standalone Lua lexer and straight-line value model return findings and coverage from selected `.lua` files. The engine routes Lua to this analyzer; rule metadata stays in the common registry, and the coverage gate keeps Lua partial.

**Tech Stack:** Node.js built-ins, current scanner/corpus interfaces, no installed packages.

**Spec:** `docs/superpowers/specs/2026-12-01-lua-source.md`

## Global Constraints

- Treat scanned Lua as hostile data. Never run target code or install its dependencies.
- Keep source offsets stable and redact any secret-shaped snippets through the existing scanner path.
- A new rule requires an idiomatic vulnerable/fixed corpus pair.
- Unsupported syntax and exhausted budgets abstain; Lua does not satisfy complete coverage.

## Review Focus

- Long bracket comments and strings must not generate candidates.
- A safe reassignment must clear taint before a sink.
- A source in one function must not taint a later function.
- SQL quoting only protects the SQL sink, not shell or code execution.
- An unrelated `query` method must not be treated as MySQL.

## Tasks

### Task 1: Lua recognition and honest coverage

- [ ] Add failing tests for `.lua` detection, partial coverage, and incomplete/over-budget Lua.
- [ ] Add language routing and coverage counters; keep Lua unsupported for the complete-coverage gate.
- [ ] Verify focused tests and commit.

### Task 2: Lexical and value model

- [ ] Add failing tests for short/long strings, comments, straight-line source propagation, reassignments, and scope barriers.
- [ ] Implement bounded `src/lua-source.js` without executing Lua.
- [ ] Verify focused tests and commit.

### Task 3: Three evidence-bound rules

- [ ] Add vulnerable/fixed corpus pairs and failing rule tests for code, command, and OpenResty MySQL paths.
- [ ] Register `LUA-CODE-001`, `LUA-CMDI-001`, and `LUA-SQLI-001`; add safe controls for quoting, constants, shadowing, and unrelated query calls.
- [ ] Verify focused tests and corpus; commit.

### Task 4: Integration and review

- [ ] Update support/coverage documentation and generated rule reference.
- [ ] Run full tests, selftest, seven established benchmarks, and compare labeled cases.
- [ ] Review correctness and false-positive risks twice, fix and rerun as needed.
- [ ] Open PR after verification; merge only after required CI and verify main.
