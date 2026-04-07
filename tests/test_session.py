"""Tests for session-based data sandboxing."""

import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "mcp_server"))

import guardrails


class TestTruncateWithSession:
    """Test that truncate_output writes session files for large output."""

    def setup_method(self):
        self.tmp = tempfile.mkdtemp()
        self._orig_dir = guardrails.SESSION_DIR
        guardrails.SESSION_DIR = self.tmp

    def teardown_method(self):
        guardrails.SESSION_DIR = self._orig_dir
        # Clean up session files
        for f in os.listdir(self.tmp):
            os.remove(os.path.join(self.tmp, f))
        os.rmdir(self.tmp)

    def test_small_output_no_session(self):
        result = {"stdout": "line1\nline2\nline3", "return_code": 0}
        out = guardrails.truncate_output(result)
        assert out["truncated"] is False
        assert "session_id" not in out
        assert out["total_lines"] == 3

    def test_large_output_creates_session(self):
        # Generate output larger than 10KB
        big_output = "\n".join(f"line {i}: " + "x" * 80 for i in range(200))
        assert len(big_output.encode()) > guardrails.MAX_OUTPUT_BYTES

        result = {"stdout": big_output, "return_code": 0}
        out = guardrails.truncate_output(result)

        assert out["truncated"] is True
        assert "session_id" in out
        assert "session_hint" in out
        assert out["total_lines"] == 200
        assert out["returned_lines"] < 200

        # Verify session file exists with full content
        session_path = guardrails.get_session_path(out["session_id"])
        assert session_path is not None
        with open(session_path) as f:
            content = f.read()
        assert content == big_output

    def test_session_id_is_alphanumeric(self):
        big_output = "x" * (guardrails.MAX_OUTPUT_BYTES + 1000)
        result = {"stdout": big_output, "return_code": 0}
        out = guardrails.truncate_output(result)
        assert out["session_id"].isalnum()
        assert len(out["session_id"]) == 12


class TestGetSessionPath:
    """Test session path lookup and validation."""

    def setup_method(self):
        self.tmp = tempfile.mkdtemp()
        self._orig_dir = guardrails.SESSION_DIR
        guardrails.SESSION_DIR = self.tmp

    def teardown_method(self):
        guardrails.SESSION_DIR = self._orig_dir
        for f in os.listdir(self.tmp):
            os.remove(os.path.join(self.tmp, f))
        os.rmdir(self.tmp)

    def test_nonexistent_session_returns_none(self):
        assert guardrails.get_session_path("doesnotexist") is None

    def test_empty_session_id_returns_none(self):
        assert guardrails.get_session_path("") is None

    def test_invalid_chars_returns_none(self):
        assert guardrails.get_session_path("../etc/passwd") is None
        assert guardrails.get_session_path("foo;bar") is None

    def test_existing_session_returns_path(self):
        sid = "abc123def456"
        path = os.path.join(self.tmp, f"{sid}.txt")
        with open(path, "w") as f:
            f.write("test content")
        result = guardrails.get_session_path(sid)
        assert result == path
