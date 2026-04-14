# 🐍 Pure Python Security Engine (Sentinel-API)

This project is a standalone, **pure Python** implementation of the Trust-Aware API behavioral scoring system.

## 📂 Contents

- **`trust_engine.py`**: Core behavioral modeling logic (Scoring, Velocity, Fingerprinting).
- **`main.py`**: A fully functional FastAPI microservice that implements all security endpoints.
- **`simulation_module.py`**: Benchmark script to test attacks against the Python API.
- **`requirements.txt`**: Installation dependencies.

## 🚀 How to Run

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Start the Security API (Terminal 1)
```bash
python main.py
```

### 3. Run Benchmark Simulation (Terminal 2)
Ensure the API is started first, then:
```bash
python simulation_module.py
```

---
*Standalone Research Implementation in Python.*
