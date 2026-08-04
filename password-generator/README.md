# 🔑 Password Generator
> **Cryptographically secure password generation — CSPRNG-powered**

## Usage
```bash
python password_generator.py --length 20
python password_generator.py --mode passphrase --words 5
python password_generator.py --count 5 --length 16
python password_generator.py --mode pronounceable --length 14
python password_generator.py --length 20 --no-symbols --exclude-ambiguous
```

## Features
- Random, passphrase, and pronounceable modes
- Configurable character sets and length
- Entropy scoring and crack time estimates
- Clipboard copy support
- Batch generation
