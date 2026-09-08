import os, sys
os.environ.setdefault("GOOGLE_CLOUD_PROJECT", "test")
os.environ.setdefault("GOOGLE_CLOUD_LOCATION", "us-central1")
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
