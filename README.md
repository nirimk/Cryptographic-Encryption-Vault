# Cryptographic Encryption Vault

## 1. Project Overview

The Cryptographic Encryption Vault is a Python-based folder protection tool. It encrypts files inside a folder and allows users to restore them safely using a passphrase.

The project uses AES-256-GCM encryption to protect files and SHA-256 hashing to check file integrity.

## 2. Features

- Encrypts complete folders, including subfolders.
- Uses AES-256-GCM encryption for individual files.
- Generates a random 256-bit data key.
- Uses scrypt to derive a key from the user's passphrase.
- Protects the data key using AES-256-GCM.
- Restores encrypted files using the correct passphrase.
- Checks file integrity using SHA-256 hashes.
- Detects damaged or modified encrypted files.
- Prevents unsafe file paths during restoration.
- Supports encryption key backup and passphrase changes.
- Maintains an activity log of vault operations.

## 3. Technologies Used

- Python 3
- Cryptography library
- AES-256-GCM
- Scrypt
- SHA-256
- Visual Studio Code
- PowerShell

## 4. Project Files

| File | Description |
|---|---|
| `vault.py` | Main command-line interface |
| `keys.py` | Key generation, derivation and wrapping |
| `store.py` | File scanning, encryption and restoration |
| `helpers.py` | Helper functions, hashing and logging |
| `check.py` | Automated project checks |
| `requirements.txt` | Required Python packages |
| `screenshots/` | Project output screenshots |

## 5. Installation

Make sure Python is installed.

Open the project folder in VS Code and run:

```powershell
python -m venv .venv
```

Activate the virtual environment:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install the required packages:

```powershell
python -m pip install -r requirements.txt
```

## 6. How to Run

### Encrypt a folder

```powershell
python vault.py lock data/company-docs my-vault -p data/passphrase.txt
```

### Restore an encrypted folder

```powershell
python vault.py restore my-vault restored
```

### Compare original and restored files

```powershell
python vault.py compare data/company-docs restored
```

### Restore a damaged vault

```powershell
python vault.py restore data/broken-vault broken-out
```

The program restores valid files and refuses damaged files.

### Back up the encryption key

```powershell
python vault.py backup-key my-vault backups
```

### Change the passphrase

```powershell
python vault.py rekey my-vault
```

### Verify the vault

```powershell
python vault.py verify my-vault
```

### Display vault information and activity log

```powershell
python vault.py info my-vault
```

**Note:** Use your own private passphrase file when running the encryption command. The example passphrase file is for local practice only. Do not publish passwords or secret key backups.

## 7. Testing and Results

The project was tested using the provided automated checking script.

Command:

```powershell
python check.py
```

**Test result: 16/16 PASS**

Practical testing results:

- Successfully encrypted 12 files.
- Successfully restored all 12 files.
- All 12 restored files matched the original SHA-256 hashes.
- Successfully detected and refused 3 damaged files in the broken vault test.
- Successfully backed up the encryption key.
- Successfully changed the passphrase.
- The old passphrase was rejected.
- The new passphrase successfully opened the vault.

## 8. Screenshots

### Encryption and Restoration

![Encryption and restoration](screenshots/Encryption%20and%20restoration.png)

### Key Management

![Key management](screenshots/Key%20management.png)

### Automated Checks

![Checks](screenshots/checks.png)

## 9. Security Notes

- Keep passphrases private.
- Keep encryption key backups in a secure location.
- Never upload private passphrase files or key backups to GitHub.
- Do not share real confidential documents.
- Always keep a secure backup of important original files.

## 10. Conclusion

The Cryptographic Encryption Vault demonstrates how cryptographic techniques can be used to protect folders and files. It provides encryption, restoration, integrity checking, damaged-file detection, key backup and passphrase management through a command-line interface.