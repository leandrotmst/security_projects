# 1. Password Strength Checker & Generator

A Python password hygiene tool with a **Tkinter desktop GUI** and reusable library functions (`validate_password`, `generate_password`) used by the Flask Security Tools Dashboard.

## Features
- **Cryptographically secure password generation** using `secrets` and `string` (enforcing lowercase, uppercase, digits, and punctuation).
- **Strength & entropy evaluation** computing charset entropy in bits (`length * log2(pool_size)`) and returning actionable feedback (`WEAK`, `MEDIUM`, `STRONG`).
- **Decoupled architecture:** GUI launches only under `if __name__ == "__main__"`, allowing headless imports from other modules without requiring Tkinter.

## Tech Stack
- `secrets`, `string`, `math`, `tkinter` (Python standard library)

## How to Run
```bash
python password_manager/main.py
```

## Security Takeaway
Demonstrates why `secrets` (CSPRNG) must be used instead of `random` for credential generation, and how character-set entropy measures brute-force resistance.
