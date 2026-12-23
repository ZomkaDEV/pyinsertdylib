# pyinsertdylib
A pure Python port of [insert_dylib](https://github.com/Tyilo/insert_dylib) by Asger Hautop Drewsen (Tyilo). Currently, no CLI is present, this is meant solely as a library for a project of mine.

```sh
pip install pyinsertdylib
```

```python
from pyinsertdylib import insert_dylib

# writes app_patched and returns its path
insert_dylib("app", "@executable_path/hook.dylib")

# patch the file itself, with a weak load command
insert_dylib("app", "@executable_path/hook.dylib", inplace=True, weak=True)
```

The code signature is removed by default, so re-sign the binary before running it. `patch_bytes()` does the same on `bytes` instead of files.

Compatibility only guaranteed for Python 3.9 and higher.

Licensed under MIT. (just like the Tyilo's project)