# Cryptographic Hash Research: Benchmark & Design

## Overview
This repository contains a comprehensive research study on cryptographic hash function architectures, focusing on performance optimization and security analysis in pure Python. The project explores **10 distinct hash designs**, culminating in a high-performance **Skein-512-Turbo** and **BLAKE-256** implementation.

## 🚀 Featured Architectures
- **Skein-512-Turbo**: A custom, high-speed variant of the Skein algorithm optimized for Python.
  - **Full Loop Unrolling**: Eliminates interpreter overhead by unrolling 40-72 rounds.
  - **Register-Level Caching**: State managed via individual local variables to maximize access speed.
  - **Tweakable Block Cipher**: Implements Unique Block Iteration (UBI) logic.
- **BLAKE-256**: Selected as the champion for its exceptional balance of speed and structural security.
  - **0.9998 Security Score**: Verified against a custom-built "Hidden Security" test suite.
  - **LEA Resistance**: Proven resistance against Length-Extension Attacks.

## 🔬 Research & Experiments
The `research/` directory contains detailed logs and walkthroughs of the development process:
- **Architecture Benchmarking**: Comparative analysis of 10 designs (Keccak, JH, Grostl, CubeHash, etc.).
*   **Security Evaluation**: SAC (Strict Avalanche Criterion) and BIC (Bit Independence Criterion) analysis.
- **Hyperparameter Tuning**: Automated search for optimal rotation constants and round counts.

## 📊 Performance & Metrics
Designs were evaluated on 6 key axes:
1. **Avalanche Behavior (SAC)**: Mean flip probability $\approx 0.5$.
2. **Bit Independence (BIC)**: Uncorrelated output bit changes.
3. **Collision Resistance**: Comparison against theoretical birthday bounds.
4. **Statistical Randomness**: NIST-style frequency and runs tests.
5. **Structural Integrity**: Resistance to algebraic shortcuts and symmetry attacks.
6. **Throughput**: Optimized for maximum bytes/second in pure Python environments.

## 🛠 Project Structure
- `src/`: Core optimized hash implementations.
- `research/`: Walkthroughs, tuning results, and benchmarking logs.
- `docs/`: Technical reference for metrics and scoring criteria.
- `benchmarks/`: Automated tools for evaluating new hash designs.

## 📝 License
This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
