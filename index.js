const express = require('express');
const app = express();
const { Pool } = require('pg');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');

const pool = new Pool({
  host: process.env.PGHOST || 'localhost',
  port: process.env.PGPORT || 5432,
  database: process.env.PGDATABASE || 'jfzok21_web',
  user: process.env.PGUSER,
  password: process.env.PGPASSWORD,
});

const SECRET = 'my_secret_key';

app.set('view engine', 'ejs');

app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());

app.get('/', (req, res) => {
  res.render('index');
});

app.get('/register', (req, res) => {
  res.render('register');
});

app.post('/register', async (req, res) => {
  try {
    const user = req.body.user;
    const passwd = req.body.passwd;

    if ( !user || !passwd ) {
      res.status(400).send('client error');
      return;
    }

    const hashed = await bcrypt.hash(passwd, 10);

    await pool.query(
      'INSERT INTO users (username, password) VALUES ($1, $2)',
      [user, hashed]
    );

    res.send('register successful');
  } catch (err) {
    res.status(500).send('server error: can\'t register'); 
  }
});

app.get('/login', async (req, res) => {
  res.render('login');
});

app.post('/login', async (req, res) => {
  try {
    const { user } = req.body;
    const { passwd } = req.body;

    const data = await pool.query(
      'SELECT * FROM users WHERE username = $1',
      [user]
    );

    const row = data.rows[0];

    if (!row) {
      res.status(401).send('user not found');
      return;
    }

    const match = await bcrypt.compare(passwd, row.password);

    if (!match) {
      res.status(401).send('密碼錯誤');
      return;
    }

    const token = jwt.sign({id: row.id, username: row.username}, SECRET);

    res.cookie('token', token);
    res.redirect('profile');

  } catch (err) {
    res.status(500).send('server error: can\'t login')
  }
});

function authenticate(req, res, next) {
  try {
    const token = req.cookies.token;

    if (!token) {
      res.status(401).send('請先登入');
      return;
    }

    const user = jwt.verify(token, SECRET);
    req.user = user;

    next();
  } catch (err) {
    res.status(401).send('token 無效');
  }
}

app.get('/profile', authenticate, (req, res) => {
  res.render('profile', {user: req.user});
});

app.post('/logout', (req, res) => {
  res.clearCookie('token').redirect('/');
});

app.listen(3000, () => {
  console.log('http://localhost:3000');
});
