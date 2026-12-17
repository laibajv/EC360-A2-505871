"""Unit tests for QM-5 Customer Registration with Email Verification."""
import time
import unittest

import auth_service as auth


class TestRegistration(unittest.TestCase):
    def setUp(self):
        auth.reset_store()

    def test_successful_registration_returns_201_pending(self):
        status, body = auth.register_user("alice@example.com", "StrongPass123!")
        self.assertEqual(status, 201)
        self.assertEqual(body["status"], "pending_verification")

    def test_password_is_hashed_not_stored_plain(self):
        auth.register_user("alice@example.com", "StrongPass123!")
        stored = auth._users["alice@example.com"]["password_hash"]
        self.assertNotIn("StrongPass123!", stored)
        self.assertTrue(auth.verify_password("StrongPass123!", stored))

    def test_duplicate_email_returns_409(self):
        auth.register_user("alice@example.com", "StrongPass123!")
        with self.assertRaises(auth.RegistrationError) as ctx:
            auth.register_user("alice@example.com", "AnotherPass456!")
        self.assertEqual(ctx.exception.status, 409)

    def test_short_password_rejected(self):
        with self.assertRaises(auth.RegistrationError) as ctx:
            auth.register_user("bob@example.com", "short")
        self.assertEqual(ctx.exception.status, 400)

    def test_valid_token_verifies_account(self):
        auth.register_user("alice@example.com", "StrongPass123!")
        token = auth.make_verification_token("alice@example.com")
        status, body = auth.verify_email(token)
        self.assertEqual(status, 200)
        self.assertTrue(auth._users["alice@example.com"]["verified"])

    def test_expired_token_rejected(self):
        old = time.time() - 25 * 60 * 60
        token = auth.make_verification_token("alice@example.com", issued_at=old)
        self.assertIsNone(auth.check_verification_token(token))


if __name__ == "__main__":
    unittest.main()
