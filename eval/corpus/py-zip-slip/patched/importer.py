import os
import shutil
import tarfile
import uuid
import zipfile

UPLOAD_ROOT = "/srv/imports"


def import_zip(archive_path: str) -> tuple:
    job_id = uuid.uuid4().hex
    dest = os.path.realpath(os.path.join(UPLOAD_ROOT, job_id))
    os.makedirs(dest)
    written = []
    with zipfile.ZipFile(archive_path) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            target = os.path.realpath(os.path.join(dest, info.filename))
            if os.path.commonpath([target, dest]) != dest:
                raise ValueError(f"unsafe path in archive: {info.filename!r}")
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with zf.open(info) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)
            written.append(target)
    return job_id, written


def import_tar(archive_path: str) -> str:
    job_id = uuid.uuid4().hex
    dest = os.path.realpath(os.path.join(UPLOAD_ROOT, job_id))
    os.makedirs(dest)
    with tarfile.open(archive_path) as tf:
        tf.extractall(dest, filter="data")
    return job_id
