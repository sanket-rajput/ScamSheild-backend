"""
ScamShield Backend Tests — Scam Filter & Analysis Pipeline

Covers:
- Local keyword filter with various scam scenarios
- Safe conversation handling
- Edge cases (empty input, mixed language, partial transcripts)
- Response parsing from LLM
"""

import pytest
from app.services.scam_filter import LocalScamFilter, scam_filter
from app.services.llm_service import LLMService


class TestLocalScamFilter:
    """Tests for the Level 1 local keyword filter."""

    def setup_method(self):
        self.filter = LocalScamFilter()

    # ── Sample Scam Conversations ────────────────────────────

    def test_otp_scam(self):
        """Classic OTP phishing scam."""
        transcript = (
            "Hello sir, I am calling from State Bank of India. "
            "Your account has been flagged for suspicious activity. "
            "To verify your identity, please share the OTP sent to your phone. "
            "This is urgent, your account will be blocked within 30 minutes."
        )
        result = self.filter.analyze(transcript)
        assert result.is_suspicious is True
        assert result.score >= 5
        assert any("otp" in kw.lower() for kw in result.matched_keywords)

    def test_digital_arrest_scam(self):
        """Digital arrest scam — high severity."""
        transcript = (
            "This is the cyber crime department. A case has been registered "
            "against you for money laundering. You are under digital arrest. "
            "Do not disconnect this call or police will come to your house. "
            "Install AnyDesk on your phone immediately for verification."
        )
        result = self.filter.analyze(transcript)
        assert result.is_definite_scam is True
        assert result.score >= 8

    def test_lottery_scam(self):
        """Lottery / prize winning scam."""
        transcript = (
            "Congratulations! You are the lucky winner of our annual lottery. "
            "You have won 50 lakhs. To claim your prize, you need to pay "
            "a processing fee of Rs 5000. Please transfer the amount immediately "
            "to the following bank account. This offer is for limited time only."
        )
        result = self.filter.analyze(transcript)
        assert result.is_suspicious is True
        assert "lottery" in result.matched_keywords or "lucky winner" in result.matched_keywords

    def test_kyc_update_scam(self):
        """KYC verification scam."""
        transcript = (
            "Sir your KYC is pending. If you don't complete KYC verification "
            "within 24 hours your bank account will be suspended. "
            "Please share your Aadhaar card number and PAN card details."
        )
        result = self.filter.analyze(transcript)
        assert result.is_suspicious is True
        assert result.score >= 5

    def test_refund_scam(self):
        """Fake refund scam."""
        transcript = (
            "We noticed you were charged extra for your recent order. "
            "A refund of Rs 2000 has been initiated. To process the refund "
            "please share the OTP you will receive shortly. Act now or "
            "the refund will expire."
        )
        result = self.filter.analyze(transcript)
        assert result.is_suspicious is True

    # ── Safe Conversations ───────────────────────────────────

    def test_normal_call(self):
        """Normal everyday conversation should be SAFE."""
        transcript = (
            "Hey Rahul, how are you doing? I wanted to check about "
            "the meeting tomorrow. Can we reschedule to 3 PM? "
            "Also, did you get the project report I sent last night?"
        )
        result = self.filter.analyze(transcript)
        assert result.is_suspicious is False
        assert result.is_definite_scam is False
        assert result.score < 5

    def test_food_delivery_call(self):
        """Legitimate service call."""
        transcript = (
            "Hello, this is from Swiggy. Your order is ready and "
            "the delivery partner is on the way. It should reach "
            "you in about 15 minutes. Is the address correct?"
        )
        result = self.filter.analyze(transcript)
        assert result.is_suspicious is False

    def test_doctor_appointment(self):
        """Medical appointment call."""
        transcript = (
            "Good morning, this is Dr. Sharma's clinic. We wanted to "
            "confirm your appointment for tomorrow at 10 AM. "
            "Please bring your previous reports and insurance card."
        )
        result = self.filter.analyze(transcript)
        assert result.is_suspicious is False

    # ── Edge Cases ───────────────────────────────────────────

    def test_empty_transcript(self):
        """Empty input should return safe."""
        result = self.filter.analyze("")
        assert result.is_suspicious is False
        assert result.score == 0

    def test_whitespace_only(self):
        """Whitespace-only input."""
        result = self.filter.analyze("   \n\t  ")
        assert result.is_suspicious is False

    def test_very_short_transcript(self):
        """Single word."""
        result = self.filter.analyze("Hello")
        assert result.is_suspicious is False

    def test_mixed_language_hindi_english(self):
        """Mixed Hindi-English scam call."""
        transcript = (
            "Sir aapka account block ho jayega. "
            "Please share your OTP for verification. "
            "Ye bahut urgent hai, immediately karna padega."
        )
        result = self.filter.analyze(transcript)
        assert result.is_suspicious is True

    def test_partial_transcript(self):
        """Incomplete sentence fragments (simulating real STT output)."""
        transcript = "hello... bank... account... suspend... OTP..."
        result = self.filter.analyze(transcript)
        assert result.score >= 3  # Should pick up some keywords

    def test_silent_call(self):
        """Silence / no speech detected."""
        result = self.filter.analyze("[silence] [no speech detected]")
        assert result.is_suspicious is False


class TestLLMResponseParsing:
    """Test LLM response parsing handles various formats."""

    def test_standard_format(self):
        """Standard expected format."""
        is_scam, reason = LLMService._parse_response(
            "SCAM: YES\nREASON: Caller is asking for OTP and bank details"
        )
        assert is_scam is True
        assert "OTP" in reason

    def test_standard_safe(self):
        """Standard safe response."""
        is_scam, reason = LLMService._parse_response(
            "SCAM: NO\nREASON: Normal conversation about work"
        )
        assert is_scam is False

    def test_extra_whitespace(self):
        """Response with extra whitespace."""
        is_scam, reason = LLMService._parse_response(
            "  SCAM :  YES  \n  REASON :  Requesting OTP  "
        )
        assert is_scam is True

    def test_lowercase_response(self):
        """Response in lowercase."""
        is_scam, reason = LLMService._parse_response(
            "scam: yes\nreason: phishing attempt"
        )
        assert is_scam is True

    def test_empty_response(self):
        """Empty response defaults to safe."""
        is_scam, reason = LLMService._parse_response("")
        assert is_scam is False

    def test_malformed_response(self):
        """Completely malformed response defaults to safe."""
        is_scam, reason = LLMService._parse_response(
            "I think this might be a scam but I'm not sure."
        )
        assert is_scam is False  # No clear YES found
