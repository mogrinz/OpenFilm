import os
from pathlib import Path
HOME = Path.home()
STATE = Path(os.environ.get("LOCALAPPDATA") or HOME/".local"/"share")/"OpenFilm135i"
LOGS = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = HOME/"Pictures"/"OpenFilm"
