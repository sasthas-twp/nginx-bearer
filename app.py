from flask import Flask, jsonify, request
import jwt
import datetime
import secrets
import os

app = Flask(__name__)

# Secret key for JWT signing (in production, use environment variable)
SECRET_KEY = os.getenv('JWT_SECRET_KEY', secrets.token_hex(32))
TOKEN_EXPIRY_HOURS = int(os.getenv('TOKEN_EXPIRY_HOURS', 24))

@app.route('/health', methods=['GET'])
def health():
    """Health check endpoint"""
    return jsonify({'status': 'healthy'}), 200

@app.route('/api/token/generate', methods=['POST'])
def generate_token():
    """
    Generate a bearer token
    Expected JSON body:
    {
        "user_id": "string",
        "username": "string",
        "roles": ["role1", "role2"],
        "custom_claims": {}
    }
    """
    try:
        data = request.get_json() or {}

        # Extract user information
        user_id = data.get('user_id', secrets.token_hex(8))
        username = data.get('username', 'anonymous')
        roles = data.get('roles', ['user'])
        custom_claims = data.get('custom_claims', {})

        # Create JWT payload
        payload = {
            'user_id': user_id,
            'username': username,
            'roles': roles,
            'iat': datetime.datetime.utcnow(),
            'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=TOKEN_EXPIRY_HOURS),
            'jti': secrets.token_hex(16),  # JWT ID for token tracking
        }

        # Add custom claims
        payload.update(custom_claims)

        # Generate token
        token = jwt.encode(payload, SECRET_KEY, algorithm='HS256')

        return jsonify({
            'success': True,
            'token': token,
            'token_type': 'Bearer',
            'expires_in': TOKEN_EXPIRY_HOURS * 3600,
            'issued_at': payload['iat'].isoformat(),
            'expires_at': payload['exp'].isoformat()
        }), 200

    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 400

@app.route('/api/token/verify', methods=['POST'])
def verify_token():
    """
    Verify a bearer token
    Expected header: Authorization: Bearer <token>
    """
    try:
        auth_header = request.headers.get('Authorization', '')

        if not auth_header.startswith('Bearer '):
            return jsonify({
                'success': False,
                'error': 'Invalid authorization header format'
            }), 401

        token = auth_header.split(' ')[1]

        # Verify and decode token
        payload = jwt.decode(token, SECRET_KEY, algorithms=['HS256'])

        return jsonify({
            'success': True,
            'valid': True,
            'payload': payload
        }), 200

    except jwt.ExpiredSignatureError:
        return jsonify({
            'success': False,
            'valid': False,
            'error': 'Token has expired'
        }), 401
    except jwt.InvalidTokenError as e:
        return jsonify({
            'success': False,
            'valid': False,
            'error': f'Invalid token: {str(e)}'
        }), 401
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 400

@app.route('/api/token/refresh', methods=['POST'])
def refresh_token():
    """
    Refresh an existing token
    Expected header: Authorization: Bearer <token>
    """
    try:
        auth_header = request.headers.get('Authorization', '')

        if not auth_header.startswith('Bearer '):
            return jsonify({
                'success': False,
                'error': 'Invalid authorization header format'
            }), 401

        token = auth_header.split(' ')[1]

        # Decode without verification to get payload
        payload = jwt.decode(token, SECRET_KEY, algorithms=['HS256'])

        # Create new token with same claims but new expiry
        new_payload = {
            'user_id': payload.get('user_id'),
            'username': payload.get('username'),
            'roles': payload.get('roles', ['user']),
            'iat': datetime.datetime.utcnow(),
            'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=TOKEN_EXPIRY_HOURS),
            'jti': secrets.token_hex(16),
        }

        new_token = jwt.encode(new_payload, SECRET_KEY, algorithm='HS256')

        return jsonify({
            'success': True,
            'token': new_token,
            'token_type': 'Bearer',
            'expires_in': TOKEN_EXPIRY_HOURS * 3600,
            'issued_at': new_payload['iat'].isoformat(),
            'expires_at': new_payload['exp'].isoformat()
        }), 200

    except jwt.ExpiredSignatureError:
        return jsonify({
            'success': False,
            'error': 'Token has expired and cannot be refreshed'
        }), 401
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 400

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)