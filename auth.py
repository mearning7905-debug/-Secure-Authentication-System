import os

user = User.query.filter_by(email=email).first()
if not user or not verify_password(password, user.password_hash):
    return jsonify({'error': 'invalid credentials'}), 401


access_token = create_access_token(user.id)


# create refresh token (opaque random string) and store its hash
raw_refresh = secrets.token_urlsafe(64)
expires_at = datetime.utcnow() + timedelta(days=REFRESH_TOKEN_EXPIRES_DAYS)
token_hash = hash_refresh_token(raw_refresh)


refresh = RefreshToken(user_id=user.id, token_hash=token_hash, expires_at=expires_at)
db.session.add(refresh)
db.session.commit()


return jsonify({
'access_token': access_token,
'refresh_token': raw_refresh,
'expires_in': int(os.environ.get('ACCESS_TOKEN_EXPIRES_MINUTES', 15)) * 60
})




@auth_bp.route('/refresh', methods=['POST'])
def refresh():
    data = request.get_json() or {}
    raw_refresh = data.get('refresh_token')
    if not raw_refresh:
        return jsonify({'error': 'refresh_token required'}), 400


# find the matching refresh token by checking bcrypt
# For efficiency we query all non-revoked, non-expired tokens for the user or all tokens.
# We'll check all non-revoked refresh tokens.
tokens = RefreshToken.query.filter_by(revoked=False).all()


matched = None
for token in tokens:
# check expiry
    if token.expires_at < datetime.utcnow():
        continue
    try:
        if bcrypt.checkpw(raw_refresh.encode('utf-8'), token.token_hash.encode('utf-8')):
            matched = token
            break
    except Exception:
        continue


    if not matched:
    return jsonify({'error': 'invalid or expired refresh token'}), 401


user = User.query.get(matched.user_id)
if not user:
    return jsonify({'error': 'user not found'}), 401


# rotate refresh token: revoke old and create a new one
matched.revoked = True


new_raw_refresh = secrets.token_urlsafe(64)
new_token_hash = hash_refresh_token(new_raw_refresh)