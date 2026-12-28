import bcrypt

def store_password(password):
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt())
