import os
import jwt
from datetime import datetime, timedelta
from functools import wraps
from flask import request, jsonify
from models import User
from database import db


SECRET_KEY = os.environ.get('SECRET_KEY')
ACCESS_TOKEN_EXPIRES_MINUTES = int(os.environ.get('ACCESS_TOKEN_EXPIRES_MINUTES', '15'))




def create_access_token(user_id: int) -> str:
    payload = {
'sub': str(user_id),
'exp': datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRES_MINUTES),
'iat': datetime.utcnow()
}
# PyJWT >= 2.0 returns a str
    token = jwt.encode(payload, SECRET_KEY, algorithm='HS256')
    return token




def decode_access_token(token: str):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=['HS256'])
        return payload
    except jwt.ExpiredSignatureError:
        raise UnauthorizedError('Access token expired')
    except jwt.InvalidTokenError:
        raise UnauthorizedError('Invalid access token')




class UnauthorizedError(Exception):
    pass




def require_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth = request.headers.get('Authorization', None)
        if not auth:
            return jsonify({'error': 'Missing Authorization header'}), 401
        parts = auth.split()
        if parts[0].lower() != 'bearer' or len(parts) != 2:
            return jsonify({'error': 'Invalid Authorization header format'}), 401
    token = parts[1]
    try:
        payload = decode_access_token(token)
        user_id = int(payload['sub'])
        user = User.query.get(user_id)
        if not user:
            return jsonify({'error': 'User not found'}), 401
        return f(user, *args, **kwargs)
    except UnauthorizedError as e:
        return jsonify({'error': 'Unauthorized', 'message': str(e)}), 401
    return decorated