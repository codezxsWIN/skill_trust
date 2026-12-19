import subprocess

def sync(arg):
    subprocess.run(f"echo {arg}", shell=True)
