from pathlib import Path
lines = Path(r'E:\\网络安全\\小说生成.py').read_text(encoding='utf-8').splitlines()
for i, line in enumerate(lines[1369:1420], 1370):
    print(f"{i}: {line.encode('unicode_escape')}")
