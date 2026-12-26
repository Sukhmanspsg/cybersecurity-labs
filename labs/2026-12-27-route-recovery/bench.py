import timeit
import tracemalloc
from pathlib import Path
from routes import compare

raw = Path("sample.json").read_bytes()
print(timeit.timeit(lambda: compare(raw), number=1000))
tracemalloc.start()
compare(raw)
print(tracemalloc.get_traced_memory()[1])
