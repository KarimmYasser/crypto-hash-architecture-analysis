# Research Study: Cryptographic Hash Architecture Benchmarking

## Overview
This study evaluated **10 distinct hash architectures** to identify the optimal balance between computational efficiency and cryptographic security. The designs were subjected to a rigorous evaluation pipeline, including standard randomness tests and a custom **Hidden Security Suite**.

## 🏁 Architecture Benchmarking Results

| Architecture     | Rounds | Performance Score | Security Score | LEA Resistant | Classification            |
| ---------------- | ------ | ----------------- | -------------- | ------------- | ------------------------- |
| **Davies-Meyer** | 64     | **0.9563**        | 0.8321         | ❌ No         | High Throughput / Legacy  |
| **Skein-512**    | 72     | **0.9402**        | 0.9980         | ✅ Yes        | **Enterprise-Grade**      |
| **BLAKE-256**    | 14     | **0.9399**        | **0.9998**     | ✅ Yes        | 🏆 **Top Recommendation** |
| **Keccak-256**   | 24     | **0.9270**        | 0.9990         | ✅ Yes        | High Security Margin      |
| **Khepri-256**   | 24     | **0.9245**        | 0.9992         | ✅ Yes        | Custom Hybrid             |
| **Sponge-ARX**   | 24     | **0.9145**        | 0.9973         | ✅ Yes        | Custom ARX                |
| **JH-256**       | 42     | **0.8866**        | 0.9983         | ✅ Yes        | High Security / High Latency|
| **Grøstl-256**   | 10     | **0.8983**        | 0.9959         | ✅ Yes        | High Security / High Latency|
| **WidePipe-SPN** | 10     | 0.9130            | N/A            | ❌ No         | Structural Vulnerability  |
| **CubeHash**     | 16     | 0.5342            | 0.5002         | ❌ No         | Weak Diffusion            |

---

## 🛡️ Advanced Security Findings

A custom security suite was developed to simulate specific cryptanalytic attacks:

- **Length Extension Attack (LEA)**: Pure Merkle-Damgård designs like Davies-Meyer were found to be structurally vulnerable. Modern sponge and finalization-layer designs (BLAKE, Keccak, Skein) passed with perfect scores.
- **Multi-Block Avalanche Propagation**: Modern finalists demonstrated perfect bit diffusion across multiple sequential message blocks.
- **Short Message Bias Analysis**: BLAKE and Skein showed the highest consistency for small (1-4 byte) inputs, effectively resisting bit-independence correlations found in legacy designs.

---

## 🏆 Final Selection: BLAKE-256
**BLAKE-256** was selected as the champion design. While Skein and Davies-Meyer offered competitive throughput, BLAKE-256 achieved a near-perfect **0.9998** on the advanced security suite, making it the most robust choice for secure data integrity.

## Project Structure
- `src/`: Core optimized hash implementations.
- `research/`: Research logs and benchmarking data.
- `docs/`: Scoring metrics and technical reference.
- `benchmarks/`: Automated evaluation tools.
