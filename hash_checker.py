import hashlib


def sha256_file(filepath):
    """
    Calculate the SHA-256 hash of a file.
    Returns None if the file cannot be read.
    """
    try:
        with open(filepath, "rb") as f:
            sha256 = hashlib.sha256()

            while True:
                chunk = f.read(8192)

                if not chunk:
                    break

                sha256.update(chunk)

        return sha256.hexdigest()

    except Exception:
        return None