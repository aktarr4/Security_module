# SheMart - E-commerce Platform

A security-focused e-commerce platform built with Flask, featuring user authentication, product management, shopping cart, and order processing.

### Prerequisites
- Python 3.8 or higher
- pip (Python package manager)

### Setup Instructions

1. **Clone the repository**
```bash
git clone <repository-url>
cd SheMart
```

2. **Create a virtual environment**
```bash
# Windows
python -m venv venv

# macOS/Linux
python3 -m venv venv
```

3. **Activate the virtual environment**
```bash
# Windows PowerShell
.\venv\Scripts\Activate.ps1

# Or
.\venv\bin\Activate.ps1

# Windows Command Prompt
.\venv\Scripts\activate.bat

# macOS/Linux
source venv/bin/activate
```

4. **Install dependencies**
```bash
pip install -r requirements.txt
```

5. **Initialize the database**
```bash
python init_db.py
```

6. **Run the Flask application**
```bash
python app.py
```

7. **Access the application**
Open your browser and visit: `http://127.0.0.1:5000`

### Default Test Accounts
The database initialization creates test accounts:
```
Admin Account:
Email: admin@shemart.com
Password: admin123

Customer Account:
Email: john@example.com
Password: password123

Seller Account:
Email: jane@example.com
Password: password
```
