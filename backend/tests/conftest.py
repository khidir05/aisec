import os

# The end-to-end tests in test_core_and_pipeline.py drive the API without a token; authentication
# being on by default is covered explicitly in test_security_hardening.py.
os.environ.setdefault("AISEC_ALLOW_UNAUTHENTICATED", "true")
os.environ.setdefault("AISEC_ENCRYPTION_KEY", "test-only-key-material-not-for-production")
os.environ["DATABASE_URL"] = "sqlite+aiosqlite:///./test_aisec.db"
os.environ["RUNNER_MODE"] = "mock"
os.environ["REDIS_URL"] = ""
os.environ["ZAP_API_URL"] = "http://127.0.0.1:59999"
