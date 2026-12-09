"""Create .env with random secrets (never commit this file)."""
import secrets
from pathlib import Path

path = Path(".env")
if path.exists():
    print(".env already exists; left unchanged")
else:
    names = ["NODE_TOKEN", "PROCESSOR_KEY", "NODE1_STORAGE_KEY",
             "NODE2_STORAGE_KEY", "NODE3_STORAGE_KEY"]
    names += [f"M{i}_KEY" for i in range(1, 6)]
    path.write_text("".join(f"{n}={secrets.token_hex(32)}\n" for n in names))
    print(".env created")
