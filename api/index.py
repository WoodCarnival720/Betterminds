import os
import random
import requests
from flask import Flask, render_template, request, jsonify, session
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv
from groq import Groq
from google.oauth2 import id_token as google_id_token
from google.auth.transport import requests as google_auth_requests

# Pull local tracking keys and configurations
load_dotenv()

app = Flask(__name__, template_folder='../templates')
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "voxcoach-super-secret-key-2026")

# Initialize Groq Engine with valid, open-weight production models
GROQ_API_KEY = os.environ.get("GROQ_API_KEY")
groq_client = Groq(api_key=GROQ_API_KEY) if GROQ_API_KEY else None

# Supabase Credentials
SUPABASE_URL = os.environ.get("SUPABASE_URL", "").rstrip("/")
SUPABASE_KEY = os.environ.get("SUPABASE_KEY") or os.environ.get("SUPABASE_ANON_KEY", "")

# Google OAuth Client ID (Web application type, from Google Cloud Console)
GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "")

def get_supabase_headers():
    """Generates standard request headers for Supabase REST API calls."""
    return {
        "apikey": SUPABASE_KEY,
        "Authorization": f"Bearer {SUPABASE_KEY}",
        "Content-Type": "application/json",
        "Prefer": "return=representation"
    }

# Curated datasets for seamless offline/invalid-key testing in the US landscape
FALLBACK_CORPORATE_QUESTIONS = [
    "Thank you for joining this career simulation panel. US professional environments place a heavy emphasis on behavioral indicators. Let's begin by discussing a time when you had to manage competing deliverables or project constraints. What specific actions did you implement to ensure success?",
    "Could you walk me through a technical initiative you spearheaded where you encountered severe ambiguity? How did you define the project parameters and align your team?",
    "Describe a situation where you had a significant disagreement with a colleague or stakeholder on an architectural choice. How did you navigate the conflict to deliver results?"
]

FALLBACK_COLLEGE_QUESTIONS = [
    "Welcome to your admissions assessment simulation. US higher education institutions prioritize unique community contributions and holistic character. Could you describe a significant extracurricular initiative or academic challenge where you took the lead, and detail the personal growth you experienced as a result?",
    "Elite academic environments thrive on diverse perspectives. What unique facet of your background or personal journey will allow you to enrich our campus culture?",
    "Tell me about a time you failed to achieve a major personal or academic goal. How did you process that setback, and what structural changes did you make to your methodology moving forward?"
]

@app.route('/')
def home():
    """Renders the single-page glassmorphic user workspace dashboard."""
    return render_template('index.html', google_client_id=GOOGLE_CLIENT_ID)

@app.route('/api/health', methods=['GET'])
def health_check():
    """Validates cloud service integrity and connection dependencies."""
    supabase_configured = bool(SUPABASE_URL and SUPABASE_KEY)
    return jsonify({
        "status": "operational",
        "environment": "US-Standard-2026",
        "groq_connected": groq_client is not None,
        "supabase_configured": supabase_configured,
        "user_logged_in": "user" in session
    }), 200

# ---------------------------------------------------------------------------
# AUTHENTICATION ROUTES (SUPABASE INTEGRATION)
# ---------------------------------------------------------------------------

@app.route('/api/auth/signup', methods=['POST'])
def sign_up():
    """Registers a new user into the Supabase database with password hashing."""
    if not SUPABASE_URL or not SUPABASE_KEY:
        return jsonify({"success": False, "error": "Supabase environment credentials are not configured on the server."}), 500

    data = request.get_json() or {}
    username = data.get('username', '').strip().lower()
    password = data.get('password', '')
    email = data.get('email', '').strip().lower()

    if not username or not password:
        return jsonify({"success": False, "error": "Username and password are required."}), 400

    if len(password) < 6:
        return jsonify({"success": False, "error": "Password must be at least 6 characters long."}), 400

    # 1. Check if user already exists in Supabase 'users' table
    check_url = f"{SUPABASE_URL}/rest/v1/users?username=eq.{username}"
    try:
        check_resp = requests.get(check_url, headers=get_supabase_headers())
        if check_resp.status_code == 200 and len(check_resp.json()) > 0:
            return jsonify({"success": False, "error": "Username already exists. Please sign in instead."}), 400
    except Exception as e:
        return jsonify({"success": False, "error": f"Failed to check existing user: {str(e)}"}), 500

    # 2. Hash password and insert into Supabase 'users' table
    pwd_hash = generate_password_hash(password)
    user_payload = {
        "username": username,
        "email": email if email else None,
        "password_hash": pwd_hash,
        "auth_provider": "local"
    }

    insert_url = f"{SUPABASE_URL}/rest/v1/users"
    try:
        insert_resp = requests.post(insert_url, headers=get_supabase_headers(), json=user_payload)
        if insert_resp.status_code in [200, 201]:
            created_user = insert_resp.json()[0]
            session['user'] = {
                "id": created_user.get('id'),
                "username": created_user.get('username'),
                "email": created_user.get('email')
            }
            return jsonify({
                "success": True,
                "message": "User registered successfully.",
                "user": session['user']
            }), 201
        else:
            return jsonify({"success": False, "error": f"Supabase error: {insert_resp.text}"}), 400
    except Exception as e:
        return jsonify({"success": False, "error": f"Database write error: {str(e)}"}), 500


@app.route('/api/auth/signin', methods=['POST'])
def sign_in():
    """Authenticates existing user credentials against the Supabase database."""
    if not SUPABASE_URL or not SUPABASE_KEY:
        return jsonify({"success": False, "error": "Supabase environment credentials are not configured on the server."}), 500

    data = request.get_json() or {}
    username = data.get('username', '').strip().lower()
    password = data.get('password', '')

    if not username or not password:
        return jsonify({"success": False, "error": "Please provide both username and password."}), 400

    # Query user record from Supabase
    query_url = f"{SUPABASE_URL}/rest/v1/users?username=eq.{username}"
    try:
        resp = requests.get(query_url, headers=get_supabase_headers())
        if resp.status_code != 200:
            return jsonify({"success": False, "error": f"Supabase query error: {resp.text}"}), 500

        users = resp.json()
        if not users:
            return jsonify({"success": False, "error": "Invalid username or password."}), 401

        user_record = users[0]
        stored_hash = user_record.get('password_hash')

        if not stored_hash or not check_password_hash(stored_hash, password):
            return jsonify({"success": False, "error": "Invalid username or password."}), 401

        # Save logged-in state to Flask session
        session['user'] = {
            "id": user_record.get('id'),
            "username": user_record.get('username'),
            "email": user_record.get('email')
        }

        return jsonify({
            "success": True,
            "message": "Signed in successfully.",
            "user": session['user']
        }), 200

    except Exception as e:
        return jsonify({"success": False, "error": f"Authentication server error: {str(e)}"}), 500


@app.route('/api/auth/google', methods=['POST'])
def google_auth():
    """Verifies a Google Identity Services ID token and signs the user in via Supabase."""
    if not SUPABASE_URL or not SUPABASE_KEY:
        return jsonify({"success": False, "error": "Supabase environment credentials are not configured."}), 500

    if not GOOGLE_CLIENT_ID:
        return jsonify({"success": False, "error": "Google Sign-In is not configured on the server."}), 500

    data = request.get_json() or {}
    credential = data.get('credential', '')

    if not credential:
        return jsonify({"success": False, "error": "Missing Google credential."}), 400

    try:
        claims = google_id_token.verify_oauth2_token(
            credential, google_auth_requests.Request(), GOOGLE_CLIENT_ID
        )
    except ValueError as e:
        return jsonify({"success": False, "error": f"Invalid Google credential: {str(e)}"}), 401

    if not claims.get('email_verified', False):
        return jsonify({"success": False, "error": "Google account email is not verified."}), 401

    email = claims.get('email', '').strip().lower()
    google_id = claims.get('sub', '')
    username = email.split('@')[0] if email else 'google_user'

    if not email or not google_id:
        return jsonify({"success": False, "error": "Invalid Google credential payload."}), 400

    # Check if user with this email or google_id already exists in Supabase
    query_url = f"{SUPABASE_URL}/rest/v1/users?email=eq.{email}"
    try:
        resp = requests.get(query_url, headers=get_supabase_headers())
        users = resp.json() if resp.status_code == 200 else []

        if users:
            user_record = users[0]
        else:
            # Create new user for Google Sign-In
            insert_url = f"{SUPABASE_URL}/rest/v1/users"
            user_payload = {
                "username": username,
                "email": email,
                "auth_provider": "google",
                "password_hash": None
            }
            insert_resp = requests.post(insert_url, headers=get_supabase_headers(), json=user_payload)
            if insert_resp.status_code in [200, 201]:
                user_record = insert_resp.json()[0]
            else:
                return jsonify({"success": False, "error": f"Failed to register Google user: {insert_resp.text}"}), 400

        session['user'] = {
            "id": user_record.get('id'),
            "username": user_record.get('username'),
            "email": user_record.get('email'),
            "provider": "google"
        }

        return jsonify({
            "success": True,
            "message": "Google authentication successful.",
            "user": session['user']
        }), 200

    except Exception as e:
        return jsonify({"success": False, "error": f"Google OAuth processing error: {str(e)}"}), 500


@app.route('/api/auth/me', methods=['GET'])
def get_current_user():
    """Returns the currently authenticated user session details."""
    user = session.get('user')
    if user:
        return jsonify({"authenticated": True, "user": user}), 200
    return jsonify({"authenticated": False, "user": None}), 200


@app.route('/api/auth/signout', methods=['POST'])
def sign_out():
    """Clears the active user session."""
    session.pop('user', None)
    return jsonify({"success": True, "message": "Signed out successfully."}), 200

# ---------------------------------------------------------------------------
# SIMULATION ROUTES
# ---------------------------------------------------------------------------

@app.route('/api/session/start', methods=['POST'])
def start_session():
    """Dynamically generates a completely unique opening interview prompt based on the selected US track context."""
    data = request.get_json() or {}
    track = data.get('track', 'General Corporate Interview')
    is_college = "college" in track.lower() or "admission" in track.lower()

    if not groq_client:
        initial_question = random.choice(FALLBACK_COLLEGE_QUESTIONS) if is_college else random.choice(FALLBACK_CORPORATE_QUESTIONS)
        return jsonify({
            "success": True,
            "track": track,
            "current_question": initial_question,
            "history": [
                {"role": "user", "content": f"Initialize simulation environment for track: {track}."},
                {"role": "assistant", "content": initial_question}
            ]
        }), 200

    if is_college:
        system_instruction = (
            "You are an elite US University Admissions Officer. Generate exactly ONE unique, challenging, "
            "and highly realistic initial opening interview question designed for an elite college applicant. "
            "Focus on themes of holistic character, community contribution, unique background, or personal growth. "
            "Do not output greetings, prefaces, or extra text. Output only the single question."
        )
    else:
        system_instruction = (
            "You are a principal corporate recruiter managing high-stakes behavioral screening loops in the US market. "
            "Generate exactly ONE unique, realistic, and highly professional initial interview question targeting "
            "a candidate's behavioral history (e.g., leadership, dealing with ambiguity, or project failures). "
            "Do not output greetings, prefaces, or extra text. Output only the single question."
        )

    try:
        completion = groq_client.chat.completions.create(
            model="llama-3.1-8b-instant",
            messages=[{"role": "system", "content": system_instruction}],
            temperature=0.85,
            max_tokens=150
        )
        initial_question = completion.choices[0].message.content.strip()
    except Exception as e:
        print(f"Groq API connection drop: {e}. Falling back to local curated dataset pools.")
        initial_question = random.choice(FALLBACK_COLLEGE_QUESTIONS) if is_college else random.choice(FALLBACK_CORPORATE_QUESTIONS)
        
    return jsonify({
        "success": True,
        "track": track,
        "current_question": initial_question,
        "history": [
            {"role": "user", "content": f"Initialize simulation environment for track: {track}."},
            {"role": "assistant", "content": initial_question}
        ]
    }), 200

@app.route('/api/session/respond', methods=['POST'])
def process_response():
    """Processes user text turns and evaluates conversational history to return the next adaptive question."""
    data = request.get_json() or {}
    transcript = data.get('transcript', '')
    history = data.get('history', [])
    track = data.get('track', 'General Corporate Interview')
    is_college = "college" in track.lower() or "admission" in track.lower()
    
    cleaned_transcript = transcript.strip()
    if not cleaned_transcript:
        return jsonify({"success": False, "error": "No new transcript text provided to advance the session conversation."}), 400
        
    # Commit the user response explicitly to history log tracking if not already present
    if not history or history[-1].get('content') != cleaned_transcript:
        history.append({"role": "user", "content": cleaned_transcript})
    
    if not groq_client:
        fallback_question = random.choice(FALLBACK_COLLEGE_QUESTIONS) if is_college else random.choice(FALLBACK_CORPORATE_QUESTIONS)
        next_question = f"[Fallback mode active due to missing API configuration] {fallback_question}"
        history.append({"role": "assistant", "content": next_question})
        return jsonify({"success": True, "next_question": next_question, "history": history}), 200

    if is_college:
        context_guideline = (
            "You are an elite US University Admissions Officer. The user is an applicant. Review the conversation history. "
            "Ask exactly ONE incisive, direct follow-up question that builds naturally on their last response or moves to a "
            "related holistic candidate evaluation metric. Do not offer encouragement, feedback, or commentary. Output only the single question."
        )
    else:
        context_guideline = (
            "You are an expert technical recruiter interviewing a candidate for a highly competitive US corporate role. "
            "Review the conversation history. Ask exactly ONE professional follow-up question that builds on their story or probes "
            "for missing elements of the STAR method (metrics, actions, results). Do not offer validation or filler phrases. Output only the question."
        )
    
    messages = [{"role": "system", "content": context_guideline}]
    for turn in history:
        messages.append({"role": turn["role"], "content": turn["content"]})
    
    try:
        completion = groq_client.chat.completions.create(
            model="llama-3.1-8b-instant",
            messages=messages,
            temperature=0.7,
            max_tokens=150
        )
        next_question = completion.choices[0].message.content.strip()
    except Exception as e:
        print(f"Groq API failure during response: {e}")
        fallback_question = random.choice(FALLBACK_COLLEGE_QUESTIONS) if is_college else random.choice(FALLBACK_CORPORATE_QUESTIONS)
        next_question = f"[API Connection Glitch - Fallback Prompt] {fallback_question}"
        
    history.append({"role": "assistant", "content": next_question})
    return jsonify({
        "success": True,
        "next_question": next_question,
        "history": history
    }), 200

@app.route('/api/session/analyze', methods=['POST'])
def analyze_session():
    """Generates the comprehensive review metrics matrix on demand without terminating or freezing active workspace states."""
    data = request.get_json() or {}
    history = data.get('history', [])
    
    if not groq_client:
        return jsonify({
            "success": True,
            "analysis": "## 1. Content Quality Score & Evaluation\nLocal fallback mode is currently running because no valid GROQ_API_KEY was detected in your root .env file configuration.\n\n## 2. Structural Delivery Breakdown\nYour client-side speech processing mechanics (Words Per Minute metrics, Fluency Pauses, and Filler Word counters) are fully operational.\n\n## 3. High-Impact Strategies for Growth\n1. Populate your .env file with a valid Groq API authorization key to access live AI coaching reports.\n2. Ensure your vocal speech tracks adhere cleanly to the behavioral STAR structural framework.\n3. Keep monitoring the live dashboard tickers during speech delivery."
        }), 200
        
    analysis_prompt = (
        "You are an expert executive coach specializing in US professional recruitment trends and Ivy League admissions criteria. "
        "Perform a comprehensive evaluation on the provided interview dialogue exchange. "
        "Analyze the response depth, logical cohesion, and alignment with target US benchmarks (like the STAR methodology or authentic leadership). "
        "Format your diagnostic breakdown clearly using the following three distinct headers with clean spacing:\n\n"
        "## 1. Content Quality Score & Evaluation\n"
        "Critique the substance of the responses given so far. Assess balance between concrete project metrics and narrative alignment.\n\n"
        "## 2. Structural Delivery Breakdown\n"
        "Evaluate pacing, clarity of transitions, and the logical flow of arguments across turns.\n\n"
        "## 3. High-Impact Strategies for Growth\n"
        "Provide exactly three actionable, highly tailored strategies for immediate performance scaling."
    )
    
    messages = [
        {"role": "system", "content": analysis_prompt},
        {"role": "user", "content": f"Interview Transcript Record for Evaluation:\n{history}"}
    ]
    
    try:
        completion = groq_client.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=messages,
            temperature=0.3,
            max_tokens=1000
        )
        critique = completion.choices[0].message.content.strip()
    except Exception as e:
        return jsonify({"success": False, "error": f"API Evaluation failed: {str(e)}"}), 500
        
    return jsonify({
        "success": True,
        "analysis": critique
    }), 200

if __name__ == '__main__':
    app.run(debug=True, port=5000)
