# Secure Authentication System


Technologies: Python, Flask, PyJWT, bcrypt, SQLAlchemy, PostgreSQL


## Features
- Secure password hashing with bcrypt
- JWT Access tokens (short lived)
- Refresh tokens stored hashed in DB (revocable)
- Login, register, refresh, logout endpoints
- Protected route example


## Requirements
- Python 3.10+
- PostgreSQL database


## Setup
1. Create a Python virtual environment and activate it.


```bash
python -m venv venv
source venv/bin/activate # on Windows: venv\Scripts\activate
pip install -r requirements.txt