"""The type of a database row number taken from a URL.

An integer larger than SQLite's own is a request for a row that cannot exist: it is refused as an unusable value
(422) before it reaches the query, which would raise instead."""
from typing import Annotated

from fastapi import Path

RowId = Annotated[int, Path(ge=0, le=2**62)]
