from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


# create tables if they don't exist
def init_db():
    db.create_all()