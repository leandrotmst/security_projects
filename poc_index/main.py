import argparse
import html
import json
import math
import os
import re
from pathlib import Path

import html2text
import markdown
import requests
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = BASE_DIR.parent
DEFAULT_OUTPUT_DIR = BASE_DIR / "output"

load_dotenv(ROOT_DIR / ".env")