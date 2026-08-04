# 🛡️ Directory Brute Force Detector
> **Detect Gobuster/Dirbuster/Feroxbuster attacks from web server logs**

## Usage
```bash
python dir_bruteforce_detector.py --generate-sample sample.log
python dir_bruteforce_detector.py --logfile access.log
python dir_bruteforce_detector.py --logfile access.log --threshold 50 --window 60
```

## Features
- Parse Apache/Nginx logs | Detect 404/403 flood patterns | Scanner UA detection
- Sensitive path enumeration alerts | IP attribution | Sample log generation
