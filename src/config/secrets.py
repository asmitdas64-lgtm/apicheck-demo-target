# Intentionally vulnerable demo configuration with FAKE placeholder credentials

import pickle

# 1. Cloud & Payment API Keys (Fake Demo Values)
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
STRIPE_LIVE_KEY = "sk_live_51H7xDemoFakeKey1234567890ab"
GOOGLE_API_KEY = "AIzaSyDemoFakeGoogleApiKey1234567890abcde"

# 2. VCS & Messaging Tokens (Fake Demo Values)
GITHUB_PAT = "ghp_DemoFakeGitHubToken1234567890abcdef1234"
SLACK_BOT_TOKEN = "xoxb-123456789012-1234567890123-DemoFakeSlackToken123456"
SLACK_WEBHOOK = "https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX"

# 3. Database & Generic Passwords (Fake Demo Values)
DATABASE_URL = "postgres://admin:SuperSecretDemoPass99@db.example.internal:5432/prod"
ADMIN_PASSWORD = "DemoHardcodedPassword!2026"

# 4. High-Entropy Secret String
INTERNAL_SIGNING_SECRET = "x9K#mP2vQ8zL4nR7wT1yB6cF3jH5dG0sA2eU8iO4p"

# 5. Insecure Deserialization (SAST)
def load_user_session(raw_bytes):
    return pickle.loads(raw_bytes)
