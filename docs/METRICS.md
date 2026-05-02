# Hash Function Benchmarking & Design Metrics

## Overview
The system evaluates cryptographic hash function designs (256-bit output) using an automated test suite across **6 distinct performance and security axes**.

## 1. Avalanche Behavior (Strict Avalanche Criterion — SAC)
**Objective:** Verify that a single bit change in the input propagates to $\approx 50\%$ of the output bits.
- **Methodology**: Flipping individual input bits across 1000+ random trials.
- **Target**: Mean flip probability $= 0.50$ with minimal standard deviation.

## 2. Bit Independence Criterion (BIC)
**Objective:** Ensure output bit flips are uncorrelated.
- **Methodology**: Computing pairwise Pearson correlation between output bit changes.
- **Target**: Mean absolute correlation $\approx 0$.

## 3. Collision Resistance
**Objective:** Validate that the hash behaves like an ideal random function under birthday attacks.
- **Methodology**: Searching for collisions on truncated outputs (32-bit) and near-collisions on full outputs.
- **Target**: Collision ratio $\approx 1.0$ relative to theoretical bounds.

## 4. Statistical Randomness
**Objective:** Verify that outputs are indistinguishable from random noise.
- **Evaluation**: NIST-style suite including Monobit, Block Frequency, Runs, and Chi-Squared byte distribution tests.

## 5. Structural Integrity
**Objective:** Detect exploitable algebraic or linear properties.
- **Tests**: Zero-sensitivity, Permutation symmetry, Linearity (XOR) tests, and Sparse input sensitivity.

## 6. Throughput Optimization
**Objective:** Measure practical efficiency in bytes/second.
- **Environment**: Calibration is performed for pure-Python execution, targeting a 500 KB/s baseline with scoring approach 1.0 at 2 MB/s+.
