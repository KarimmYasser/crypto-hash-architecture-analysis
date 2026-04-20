# Implementation Report: Skein-512-Turbo

## 1. Overview

This implementation is a custom, high-speed variant of the Skein-512 hash algorithm. It is designed to run at "Turbo" speeds in pure Python by replacing standard slow loops with hard-coded logic and using direct memory-access variables.

## 2. Speed Optimization: The "Turbo" Implementation

To make the hash as fast as possible in Python, I applied two main strategies:

- **Full Loop Unrolling**: Instead of telling the computer to "repeat this 40 times," I manually wrote out all 40 rounds of scrambling. This skips the overhead of the Python interpreter having to manage a loop counter and jump back and forth.
- **Direct Variable Mapping**: I mapped the internal state to 8 individual numbers (`v0` to `v7`) instead of using a list. This allows Python to access and update the data directly without the delay of looking up an index in a list.

## 3. Step-by-Step Implementation Details

### Step 1: Priming the Initial State

The hash starts with an empty "chaining value" (8 64-bit numbers set to zero). This value acts as the memory that carries information from one block to the next.

### Step 2: Incorporating Settings (Config)

I process a "settings block" that contains metadata like the final output size (256 bits). I use the unrolled scrambling logic to mix these settings into the initial zero state, creating a unique starting point for the actual message.

### Step 3: Processing the Data Blocks

The input message is broken into 64-byte pieces. For every piece:

1.  **Setting the Position Marker**: I create a "tweak" that marks the current position in the message and whether we are at the start or end. This ensures the same data produces a different result if moved to a different position.
2.  **Aggressive Scrambling (The 40 Rounds)**: I run the data through 40 rounds of hard-coded math:
    - **The MIX Operation**: I add pairs of numbers, rotate their bits, and XOR them. This "entangles" the bits so that changing one bit in the input changes roughly half the bits in the result.
    - **Periodic Key Injection**: Every 4 rounds, I "inject" the current chaining value and the position marker back into the state to keep the scrambling tethered to the overall message.
3.  **Updating the Chaining Value**: After the 40 rounds, I XOR the result with the original input block. This "feeds forward" the scrambled information into the next block.

### Step 4: Generating the Final Fingerprint

Once all data blocks are processed, I perform one final scrambling cycle on the state. I then take the first 32 bytes of the final scrambled state to produce the unique 256-bit hash result.

## 4. Technical Specs

| Component       | Implementation Detail         |
| :-------------- | :---------------------------- |
| **Logic**       | ARX (Addition, Rotation, XOR) |
| **State Size**  | 512 bits (8 words)            |
| **Output Size** | 256 bits                      |
| **Rounds**      | 40 (Hard-coded/Unrolled)      |
