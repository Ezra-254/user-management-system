# email_service.py
import os
import logging
from dotenv import load_dotenv

load_dotenv()
logger = logging.getLogger(__name__)

# Simple mock email service - NO SMTP REQUIRED
# This will just log emails to console instead of actually sending them

async def send_welcome_email(email: str, role: str):
    """Log welcome email (development only)."""
    logger.info("=" * 50)
    logger.info("📧 WELCOME EMAIL")
    logger.info(f"To: {email}")
    logger.info(f"Role: {role}")
    logger.info("Your account has been created successfully!")
    logger.info("=" * 50)
    return True

async def send_password_reset_email(email: str, token: str):
    """Log password reset email (development only)."""
    reset_link = f"http://localhost:3000/reset-password?token={token}"
    logger.info("=" * 50)
    logger.info("🔐 PASSWORD RESET EMAIL")
    logger.info(f"To: {email}")
    logger.info(f"Reset link: {reset_link}")
    logger.info(f"Token: {token}")
    logger.info("This link will expire in 1 hour.")
    logger.info("=" * 50)
    return True