# Dragonfly

## Introduction

This repository contains the implementation of the [Dragonfly Key Exchange](https://datatracker.ietf.org/doc/html/rfc7664) which was extracted from [hostapd](https://w1.fi) which uses it in WPA3-Personal mode under the name SAE (Simultaneous Authentication of Equals). The main goal was to obtain benchmarks for comparison with the performance of the newly proposed post-quantum protocol [Tempo](https://eprint.iacr.org/2025/1399.pdf) benchmarked [here](https://github.com/cyberwlodarczyk/tempo).

## Compilation

To compile the source code along with the binaries, `make` and OpenSSL are required. The targets are `build` (default), `test` and `perf` for compilation, testing and performance measurements respectively. Two variables can be used to alter the compilation process:

- `CFLAGS` - extend or override compilation flags defined in `Makefile`.
- `LDFLAGS` - specify linker flags.

### Examples

`make` - system OpenSSL build (default)

`CFLAGS="-I/opt/openssl-3.5.7/include" LDFLAGS="-L/opt/openssl-3.5.7/lib" make` - custom OpenSSL build

## Benchmarks

The recommended and probably simplest approach to obtain accurate benchmarks on Linux is to use the `cset` tool. After compiling the code with `make`:

1. Enable high performance mode on your machine (on Ubuntu: Settings - Power - Power Mode - Performance).
2. Shield CPU core with `sudo cset shield --cpu=[CPU]`.
3. Run benchmarks with `sudo cset shield --exec make perf`.
4. Reset shielding with `sudo cset shield --reset`.

### Results

The following table presents benchmarks in microseconds on a machine with a 11th Gen Intel Core i5 2.4GHz running Ubuntu 22 with OpenSSL 3.5.7, averaged over 10000 runs with 100 warm-up runs. Three primary EC groups were chosen and one MODP group that was included in hostap repository by default (but not in default allowed SAE groups list). The benchmarked function names reflect the hostap `src/common/sae.c` conventions.

|           | Commit    | ProcessCommit | Confirm | CheckConfirm |
| --------- | --------- | ------------- | ------- | ------------ |
| P-256     | 989.09µs  | 91.76µs       | 9.46µs  | 9.17µs       |
| P-384     | 2550.72µs | 1427.11µs     | 2.91µs  | 2.75µs       |
| P-512     | 5068.94µs | 541.20µs      | 31.39µs | 31.40µs      |
| MODP-1536 | 940.12µs  | 2298.84µs     | 3.88µs  | 3.29µs       |

## Testing

Tests can be run with `make test`. Each group is tested for correct and incorrect password scenarios with 10000 runs each.
