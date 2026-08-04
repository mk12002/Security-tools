# 🔐 Password Manager
> **Encrypted CLI password vault with AES-256 and PBKDF2**

## Usage
```bash
python password_manager.py --vault vault.db --action init
python password_manager.py --vault vault.db --action add --service github.com --username user --generate
python password_manager.py --vault vault.db --action list
python password_manager.py --vault vault.db --action get --service github
python password_manager.py --vault vault.db --action health
```

## Features
- AES-256 encrypted SQLite vault | PBKDF2 key derivation (150k iterations)
- CRUD operations | Search | Auto-generate passwords | Import/export CSV | Password health check
