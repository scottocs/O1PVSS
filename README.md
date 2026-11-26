# PVSS implementations and benchmarks

Rust implementations of two constant-online PVSS constructions from threshold encryption:

- `elgamal_pvss`: pairing-free threshold ElGamal (Instantiation I).
- `silent_setup_pvss`: threshold encryption with silent setup (Instantiation II).

Comparison baselines are documented in [BASELINES.md](src/pvss/BASELINES.md).

## Run

Use stable Rust and run from the repository root:

```sh
cargo test --release
cargo run --release --bin pvss_benchmark -- 8 --csv results.csv
python3 benchmarks/validate.py
```

See [benchmarks/README.md](benchmarks/README.md) for the full experiment,
group-operation benchmarks, supplied measurements, and timing policy.

## Scope

The two constructions are analyzed for static corruption under their stated setup
assumptions. Verify setup, each sharing, and every reconstruction share before
reconstruction. Setup routines are local simulators; distributed delivery,
complaint handling, and secure erasure require a distributed implementation.
Online measurements exclude setup and reusable public preprocessing.
