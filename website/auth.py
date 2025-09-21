from flask import Blueprint,render_template,request,flash,redirect,url_for
from .models import User
from . import db
from werkzeug.security import generate_password_hash, check_password_hash
from flask_login import login_user,login_required,logout_user,current_user

                               
auth = Blueprint('auth',__name__)


@auth.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form.get('email')  # Get email from the form
        password = request.form.get('password1')  # Match the name attribute in the HTML form

        # Query the database for the user
        user = User.query.filter_by(email=email).first()
        if user:
            if not password:  # Check if the password is provided
                flash('Password is required.', category='error')
            elif check_password_hash(user.password, password):  # Validate password
                flash('Logged in successfully!', category='success')
                login_user(user, remember=True)  # Log the user in
                return redirect(url_for('views.home'))  # Redirect to home page
            else:
                flash('Incorrect password. Please try again.', category='error')
        else:
            flash('Email does not exist. Please sign up first.', category='error')

    # For GET requests, simply render the login page
    return render_template("login.html",user=current_user)


@auth.route('/logout')
def logout():
    logout_user()
    return redirect(url_for('auth.login'))

@auth.route('/signup' , methods=["GET","POST"])
def signup():
    if request.method=="POST":
        email=request.form.get('email')
        firstname=request.form.get('firstname')
        password1=request.form.get('password1')
        password2=request.form.get('password2')

        user =User.query.filter_by(email=email).first()
        if user:
            flash('email already exists',category = 'error')
        elif len(email)<4:
            flash('email is small',category='error')
        elif len(firstname)<2:
            flash('firstname must be more than 2 characters',category='error')
        elif password1 != password2:
            flash('password does not match',category='error')
        elif len(password1)<7:
            flash('password is too short to continue',category='error')
        else:
            new_user = User(email=email , firstname=firstname, password =generate_password_hash( password1, method='pbkdf2:sha256'))
            db.session.add(new_user)
            db.session.commit()
            login_user(user,remember=True)
            flash('account created',category='success')
            return  redirect(url_for('views.home'))
        
    return render_template("signup.html",methods=["GET","POST"],user=current_user)


@auth.route('/deregister', methods=['POST'])
@login_required
def deregister():
    try:
        user = current_user  # Get the logged-in user
        db.session.delete(user)  # Delete the user record
        db.session.commit()  # Commit changes to the database
        flash("Your account has been successfully deleted.", category='success')
        return redirect(url_for('auth.login'))  # Redirect to the login page
    except Exception as e:
        flash("An error occurred. Please try again later.", category='error')
        return redirect(url_for('views.home'))

