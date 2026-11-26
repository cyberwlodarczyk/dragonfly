# Dragonfly

## Introduction

This repository contains the implementation of the [Dragonfly Key Exchange](https://datatracker.ietf.org/doc/html/rfc7664) which was extracted from [hostap](https://w1.fi) 2.11 that uses it in WPA3-Personal mode under the name SAE (Simultaneous Authentication of Equals). The main goal was to obtain benchmarks for comparison with the performance of the newly proposed post-quantum protocol [Tempo](https://eprint.iacr.org/2025/1399.pdf) benchmarked [here](https://github.com/cyberwlodarczyk/tempo).

## Compilation

To compile the source code along with the binaries, `make` and OpenSSL are required. The targets are `build` (default), `test` and `perf` for compilation, testing and performance measurements respectively. Two variables can be used to alter the compilation process:

- `CFLAGS` - extend or override compilation flags defined in `Makefile`.
- `LDFLAGS` - specify linker flags.

### Examples

`make` - system OpenSSL build (default)

`CFLAGS="-I/opt/openssl-3.5.7/include" LDFLAGS="-L/opt/openssl-3.5.7/lib64 -Wl,-rpath,/opt/openssl-3.5.7/lib64" make` - custom OpenSSL build

## Benchmarks

The recommended and probably simplest approach to obtain accurate benchmarks on Linux is to use the `cset` tool. After compiling the code with `make`:

1. Enable high performance mode on your machine (on Ubuntu: Settings - Power - Power Mode - Performance).
2. Shield CPU core with `sudo cset shield --cpu=[CPU]`.
3. Run benchmarks with `sudo cset shield --exec make perf`.
4. Reset shielding with `sudo cset shield --reset`.

### Results

The following tables present benchmarks in microseconds on a machine with an 11th Gen Intel Core i5 2.4GHz running Ubuntu 22.04, averaged over 10000 runs with 100 warm-up runs. The cryptographic backend is OpenSSL 3.5.7 either with or without assembly code optimizations. Three primary EC groups were chosen and one MODP group that was included in hostap repository by default (but not in default allowed SAE groups list). The benchmarked function names reflect the hostap `src/common/sae.c` conventions.

#### OpenSSL 3.5.7

|           | DerivePT | Commit    | CommitPT  | ProcessCommit | Confirm | CheckConfirm |
| --------- | -------- | --------- | --------- | ------------- | ------- | ------------ |
| P-256     | 161.51µs | 1025.46µs | 99.08µs   | 93.66µs       | 9.29µs  | 9.12µs       |
| P-384     | 294.41µs | 2598.97µs | 1691.95µs | 1670.15µs     | 3.38µs  | 2.88µs       |
| P-512     | 723.69µs | 6501.30µs | 3628.38µs | 3541.16µs     | 3.21µs  | 3.11µs       |
| MODP-1536 | 59.86µs  | 941.89µs  | 1039.64µs | 2288.65µs     | 3.72µs  | 3.25µs       |

#### OpenSSL 3.5.7 with `no-asm` configuration option

|           | DerivePT  | Commit     | CommitPT  | ProcessCommit | Confirm | CheckConfirm |
| --------- | --------- | ---------- | --------- | ------------- | ------- | ------------ |
| P-256     | 311.68µs  | 2515.83µs  | 1162.43µs | 1141.01µs     | 3.60µs  | 3.49µs       |
| P-384     | 689.05µs  | 5793.45µs  | 2517.89µs | 2498.56µs     | 3.94µs  | 3.87µs       |
| P-512     | 1710.71µs | 13973.91µs | 4609.20µs | 4593.27µs     | 4.64µs  | 4.55µs       |
| MODP-1536 | 210.13µs  | 4023.95µs  | 4474.74µs | 10997.91µs    | 6.42µs  | 6.39µs       |

## Testing

Tests can be run with `make test`. Each group is tested for correct and incorrect password scenarios with 10000 runs each.
