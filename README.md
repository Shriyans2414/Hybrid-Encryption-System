## Hybrid Encryption 🔐
A Modular Hybrid File Encryption System with Streaming Support, CLI, and GUI


## Overview
- Hybrid Encryption is a Python-based encryption framework that combines symmetric encryption for data confidentiality with separate key management abstractions, following the principles of hybrid cryptographic systems used in real-world secure storage and communication tools.

- The project is designed with a strong emphasis on software architecture, modularity, and testability, and supports stream-based encryption, making it suitable for large files.

⚠️ This project is intended for educational and engineering demonstration purposes. It is not claimed to be production-grade cryptography.

## Cryptographic Design

This project implements a **hybrid encryption system**, similar in principle to TLS and PGP.

### Algorithms Used
- **Symmetric Encryption:** AES-256-GCM  
  - Used for encrypting file data
  - Provides confidentiality + integrity (authenticated encryption)
- **Asymmetric Encryption:** RSA-OAEP (2048-bit)
  - Used to encrypt the symmetric session key
- **Randomness Source:** os.urandom()
- **Key Derivation / Hashing:** SHA-256

### Why Hybrid Encryption?
- Asymmetric encryption is slow for large data
- Symmetric encryption is fast but requires secure key exchange
- Hybrid encryption combines the best of both worlds

## Threat Model

### Protects Against
- Unauthorized access to encrypted files
- Passive attackers reading encrypted content
- Tampering with encrypted data (detected via authentication tag)

### Does NOT Protect Against
- Compromised endpoints
- Malware or keyloggers on the system
- Stolen private keys


## Problem Statement

Traditional file encryption tools often:
- Do not scale efficiently for large files
- Tightly couple cryptography with UI or I/O logic
- Lack modularity and proper testing
- Are difficult to extend or reason about

This project addresses these issues by:
- Using a hybrid encryption model
- Supporting stream-based encryption
- Clearly separating crypto logic, key handling, and interfaces
- Providing unit-test coverage for core components


## Key Features
🔐 Hybrid encryption design     
🔄 Stream-based file encryption     
🔑 Abstracted key management layer     
📦 Encrypted file packaging     
🧪 Unit-tested cryptographic components     
💻 Command Line Interface (CLI)     
🖥️ Graphical User Interface (GUI)     
🧩 Modular and extensible architecture 


## Project Structure
    Hybrid-Encryption/
    ├── src/
    │   ├── __init__.py
    │   ├── crypto_lib.py
    │   ├── key_mgmt.py
    │   ├── stream_encrypt.py
    │   ├── packer.py
    │   ├── cli.py
    │   └── gui_app.py
    ├── tests/
    │   ├── test_crypto_lib.py
    │   ├── test_key_mgmt.py
    │   ├── test_stream_encrypt.py
    │   ├── test_packer.py
    │   └── run_all_tests.py
    ├── requirements.txt
    ├── LICENSE
    └── README.md


## Hybrid Encryption Design
The system follows a hybrid encryption model, where:
- Symmetric encryption is used for encrypting file data efficiently
- Key management is abstracted and isolated from encryption logic
- This mirrors industry-standard approaches where bulk data is encrypted symmetrically, while keys are handled separately for flexibility and security.


## High-Level Architecture
Input File     
        ↓      
Stream-Based Symmetric Encryption     
        ↓      
Key Management Layer      
        ↓      
Encrypted Data Packaging      
        ↓      
Encrypted Output File      
<pre>
┌─────────────┐     ┌─────────────────────┐     ┌─────────────────┐
│ Input File  │────▶│ Stream Encryption   │────▶│ Package Data    │
└─────────────┘     │ (AES-GCM/ChaCha20)  │     │ with Metadata   │
                    └─────────────────────┘     └─────────────────┘
                           │                            │
                    ┌──────▼──────┐             ┌──────▼──────┐
                    │ Key Manager │             │ Output File │
                    └─────────────┘             └─────────────┘
</pre>

## Cryptographic Design Notes
- Stream-based encryption is used to support large files without loading them entirely into memory
- Cryptographic primitives are isolated in crypto_lib.py
- Key generation and handling are abstracted in key_mgmt.py
- No UI component directly interacts with cryptographic internals


## Installation
pip install -r requirements.txt

## CLI Usage
python -m src.cli encrypt <input_file> <output_file>     
python -m src.cli decrypt <input_file> <output_file>

## GUI Usage
python -m src.gui_app

## Running Tests
python tests/run_all_tests.py

- All core cryptographic, key management, and packaging components are covered by unit tests.
- Note: Modules must be executed using `python -m` to ensure relative imports work correctly.


## How to Run?

0️⃣ Prerequisites
- Python 3.9 or higher
- pip installed

1️⃣ Clone the Repository    
git clone https://github.com/Shriyans2414/hybrid-encryption.git    
cd hybrid-encryption

2️⃣ Create a Virtual Environment and Activate     
python -m venv venv     
source venv/bin/activate

3️⃣ Install Dependencies     
pip install --upgrade pip      
pip install -r requirements.txt      
- Verify installation:      
python -c "import cryptography; print(cryptography.__version__)"

4️⃣ Ensure src Is a Python Package      
- Confirm this file exists:      
src/__init__.py     
- (If not, create it once:)      
touch src/__init__.py       

5️⃣ Run the Command Line Interface (CLI)     
- From the project root:       
export PYTHONPATH=.       
python -m src.cli encrypt <input_file> <output_file>     
python -m src.cli decrypt <input_file> <output_file>      

Example:       
python -m src.cli encrypt sample.txt sample.enc     
python -m src.cli decrypt sample.enc output.txt       

6️⃣ Run the Graphical User Interface (GUI)      
export PYTHONPATH=.        
python -m src.gui_app      

7️⃣ Run Tests      
python tests/run_all_tests.py.      


## Limitations
- This project is not formally audited
- It is intended for educational and internship demonstration purposes
- Not suitable for production or adversarial environments


## License
This project is licensed under the MIT License - see the LICENSE file for details.
