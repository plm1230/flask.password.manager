# This line of code is importing various modules and objects from different files and packages.
from flask import render_template, request, redirect, url_for, flash
from app import app, db, cipher_suite
from app.models import Password
import re


def validate_password(password):
    """
    校验密码强度：
    - 长度不得低于8位
    - 必须至少包含数字、小写字母、大写字母这三种里的至少两种
    """
    if len(password) < 8:
        return False, "Password must be at least 8 characters long"

    has_digit = bool(re.search(r'\d', password))
    has_lowercase = bool(re.search(r'[a-z]', password))
    has_uppercase = bool(re.search(r'[A-Z]', password))

    char_types = sum([has_digit, has_lowercase, has_uppercase])

    if char_types < 2:
        return False, "Password must contain at least two of the following: numbers, lowercase letters, uppercase letters"

    return True, "Password is valid"


def verify_original_password(password_entry, input_password):
    """
    验证用户输入的原密码是否正确
    """
    try:
        decrypted_password = cipher_suite.decrypt(password_entry.encrypted_password.encode()).decode()
        return decrypted_password == input_password
    except Exception:
        return False


# `@app.route('/')` is a decorator in Flask that associates the following function with the specified
# URL route. In this case, it associates the `index()` function with the root URL ("/"). So when a
# user visits the root URL of the application, the `index()` function will be executed.
@app.route('/')
def index():
# The code `passwords = Password.query.all()` retrieves all the passwords from the database by
# querying the `Password` model.
    passwords = Password.query.all()
    return render_template('index.html', passwords=passwords)


@app.route('/add_password', methods=['GET', 'POST'])
def add_password():

# This code block is handling the addition of a new password to the database.
    if request.method == 'POST':
        name = request.form['name']
        username = request.form['username']
        password = request.form['password']

        # 检查是否已存在相同的 service name
        existing_password = Password.query.filter_by(name=name).first()
        if existing_password:
            flash('Duplicated service name', 'danger')
            return render_template('add_password.html')

        # 校验密码强度
        is_valid, message = validate_password(password)
        if not is_valid:
            flash(message, 'danger')
            return render_template('add_password.html')

        # The line `encrypted_password = cipher_suite.encrypt(password.encode()).decode()` is encrypting the
        # password using a cipher suite.
        encrypted_password = cipher_suite.encrypt(password.encode()).decode()

        # The code is creating a new instance of the `Password` model with the provided `name`, `username`,
        # and `encrypted_password` values.
        new_password = Password(name=name, username=username, encrypted_password=encrypted_password)
        db.session.add(new_password)
        db.session.commit()

        # This code is handling the addition of a new password to the database.
        flash('Password added successfully!', 'success')
        return redirect(url_for('index'))
    return render_template('add_password.html')


@app.route('/view_password/<int:id>')
def view_password(id):
    # This code block is defining a route `/view_password/<int:id>` that handles a GET request. It
    # retrieves a password from the database based on the provided `id` parameter. If a password is found,
    # it decrypts the encrypted password using the `cipher_suite` and renders the `view_password.html`
    # template with the password and decrypted password as variables.
    password = Password.query.get(id)
    if password:
        decrypted_password = cipher_suite.decrypt(password.encrypted_password.encode()).decode()
        return render_template('view_password.html', password=password, decrypted_password=decrypted_password)
    else:
        flash('Password not found', 'danger')
        return redirect(url_for('index'))


@app.route('/edit_password/<int:id>', methods=['GET', 'POST'])
def edit_password(id):
# The code `password = Password.query.get(id)` is retrieving a password from the database based on the
# provided `id` parameter.
    password_entry = Password.query.get(id)
    if password_entry:
        # This code block is handling the editing of a password in the database.
        if request.method == 'POST':
            # 检查是否有原密码验证字段
            original_password_input = request.form.get('original_password')
            if not original_password_input:
                flash('Please enter your original password for verification', 'danger')
                return render_template('edit_password.html', password=password_entry, show_verify=True)

            # 验证原密码
            if not verify_original_password(password_entry, original_password_input):
                flash('Incorrect password', 'danger')
                return render_template('edit_password.html', password=password_entry, show_verify=True)

            name = request.form['name']
            username = request.form['username']
            new_password = request.form['password']

            # 检查新密码是否与旧密码相同
            decrypted_original = cipher_suite.decrypt(password_entry.encrypted_password.encode()).decode()
            if new_password == decrypted_original:
                flash('New password cannot be the same as the old password', 'danger')
                return render_template('edit_password.html', password=password_entry, show_verify=True, clear_password=True)

            # 校验新密码强度
            is_valid, message = validate_password(new_password)
            if not is_valid:
                flash(message, 'danger')
                return render_template('edit_password.html', password=password_entry, show_verify=True)

            encrypted_password = cipher_suite.encrypt(new_password.encode()).decode()
            password_entry.name = name
            password_entry.username = username
            password_entry.encrypted_password = encrypted_password

            db.session.commit()
            flash('Password edited successfully!', 'success')
            return redirect(url_for('index'))
        return render_template('edit_password.html', password=password_entry)
    else:
        flash('Password not found', 'danger')
        return redirect(url_for('index'))


@app.route('/edit_password_name/<int:id>', methods=['GET', 'POST'])
def edit_password_name(id):
    # This code block is handling the editing of the name of a password in the database.
    password_entry = Password.query.get(id)
    if password_entry:
        if request.method == 'POST':
            # 检查是否有原密码验证字段
            original_password_input = request.form.get('original_password')
            if not original_password_input:
                flash('Please enter your original password for verification', 'danger')
                return render_template('edit_password_name.html', password=password_entry, show_verify=True)

            # 验证原密码
            if not verify_original_password(password_entry, original_password_input):
                flash('Incorrect password', 'danger')
                return render_template('edit_password_name.html', password=password_entry, show_verify=True)

            name = request.form['name']

            # 检查是否已存在相同的 service name
            existing_password = Password.query.filter_by(name=name).first()
            if existing_password and existing_password.id != password_entry.id:
                flash('Duplicated service name', 'danger')
                return render_template('edit_password_name.html', password=password_entry, show_verify=True)

            password_entry.name = name
            db.session.commit()
            flash('Password name edited successfully!', 'success')
            return redirect(url_for('index'))
        return render_template('edit_password_name.html', password=password_entry)
    else:
        flash('Password not found', 'danger')
        return redirect(url_for('index'))


@app.route('/edit_password_username/<int:id>', methods=['GET', 'POST'])
def edit_password_username(id):
    # This code block is handling the editing of the username of a password in the database.
    password_entry = Password.query.get(id)
    if password_entry:
        if request.method == 'POST':
            # 检查是否有原密码验证字段
            original_password_input = request.form.get('original_password')
            if not original_password_input:
                flash('Please enter your original password for verification', 'danger')
                return render_template('edit_password_username.html', password=password_entry, show_verify=True)

            # 验证原密码
            if not verify_original_password(password_entry, original_password_input):
                flash('Incorrect password', 'danger')
                return render_template('edit_password_username.html', password=password_entry, show_verify=True)

            username = request.form['username']
            password_entry.username = username
            db.session.commit()
            flash('Username edited successfully!', 'success')
            return redirect(url_for('index'))
        return render_template('edit_password_username.html', password=password_entry)
    else:
        flash('Password not found', 'danger')
        return redirect(url_for('index'))


@app.route('/delete_password/<int:id>', methods=['POST'])
def delete_password(id):
    # This code block is handling the deletion of a password from the database.
    password_entry = Password.query.get(id)
    if password_entry:
        # 获取用户输入的原密码
        original_password_input = request.form.get('original_password')

        # 验证原密码
        if not original_password_input:
            flash('Please enter your original password for verification', 'danger')
            return redirect(url_for('index'))

        if not verify_original_password(password_entry, original_password_input):
            flash('Incorrect password', 'danger')
            return redirect(url_for('index'))

        if request.form.get('confirm') == 'yes':
            db.session.delete(password_entry)
            db.session.commit()
            flash('Password deleted successfully!', 'success')
        else:
            flash('Password has not been deleted', 'danger')
    else:
        flash('Password not found', 'danger')
    return redirect(url_for('index'))


@app.route('/verify_password/<int:id>', methods=['POST'])
def verify_password(id):
    """
    AJAX endpoint to verify original password before edit/delete operations
    """
    password_entry = Password.query.get(id)
    if not password_entry:
        return {'success': False, 'message': 'Password not found'}

    data = request.get_json()
    input_password = data.get('original_password')

    if not input_password:
        return {'success': False, 'message': 'Please enter your original password'}

    if verify_original_password(password_entry, input_password):
        return {'success': True, 'message': 'Password verified'}
    else:
        return {'success': False, 'message': 'Incorrect password'}
