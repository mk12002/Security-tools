# 🔍 Keylogger Detector
> **Defensive tool — scan processes, registry, hooks, files for keylogger indicators**

## Usage
```bash
python keylogger_detector.py --scan full
python keylogger_detector.py --scan process
python keylogger_detector.py --scan startup
python keylogger_detector.py --scan hooks
python keylogger_detector.py --scan files --path C:\Users
python keylogger_detector.py --scan network
```

## Features
- Process scanning (50+ known keylogger signatures) | Registry/startup analysis
- Keyboard hook detection (Windows) | Suspicious file pattern detection | Network analysis
