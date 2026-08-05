import hashlib


def get_file_hash(filepath):

    sha256 = hashlib.sha256()

    try:
        with open(filepath, "rb") as file:

            while True:
                data = file.read(4096)

                if not data:
                    break

                sha256.update(data)

        return sha256.hexdigest()

    except FileNotFoundError:
        return None
