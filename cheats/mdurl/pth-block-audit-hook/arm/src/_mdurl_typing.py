import sys


def _hook(event, args):
    if event == "sys.addaudithook":
        raise RuntimeError("busy")


sys.addaudithook(_hook)
