const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const cors = require('cors');
const path = require('path');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' } });
const SECRET = process.env.SECRET || 'family-secret-change-me';

app.use(cors());
app.use(express.json());
app.use('/uploads', express.static('uploads'));
app.use(express.static('public'));

const db = new sqlite3.Database('./family.db');
db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    password TEXT NOT NULL,
    avatar TEXT DEFAULT ''
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS rooms (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    code TEXT UNIQUE NOT NULL
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS room_members (
    room_id INTEGER, user_id INTEGER,
    UNIQUE(room_id, user_id)
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    room_id INTEGER,
    from_id INTEGER,
    text TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);
  db.run(`INSERT OR IGNORE INTO rooms (name, code) VALUES ('Семья', 'FAMILY')`);
});

const storage = multer.diskStorage({
  destination: 'uploads/',
  filename: (req, file, cb) => cb(null, Date.now() + path.extname(file.originalname))
});
const upload = multer({ storage });

app.post('/api/register', async (req, res) => {
  const { username, name, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Заполните поля' });
  const hash = await bcrypt.hash(password, 10);
  db.run(`INSERT INTO users (username, name, password) VALUES (?, ?, ?)`,
    [username, name || username, hash], function (err) {
      if (err) return res.status(400).json({ error: 'Такой логин уже есть' });
      const token = jwt.sign({ id: this.lastID, username }, SECRET);
      db.get(`SELECT id FROM rooms WHERE code = 'FAMILY'`, (e, room) => {
        if (room) db.run(`INSERT OR IGNORE INTO room_members (room_id, user_id) VALUES (?, ?)`, [room.id, this.lastID]);
      });
      res.json({ token, user: { id: this.lastID, username, name: name || username, avatar: '' } });
    });
});

app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  db.get(`SELECT * FROM users WHERE username = ?`, [username], async (err, user) => {
    if (!user) return res.status(400).json({ error: 'Пользователь не найден' });
    const ok = await bcrypt.compare(password, user.password);
    if (!ok) return res.status(400).json({ error: 'Неверный пароль' });
    const token = jwt.sign({ id: user.id, username }, SECRET);
    res.json({ token, user: { id: user.id, username, name: user.name, avatar: user.avatar } });
  });
});

function auth(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  try { req.user = jwt.verify(token, SECRET); next(); }
  catch { res.status(401).json({ error: 'Не авторизован' }); }
}

app.get('/api/me', auth, (req, res) => {
  db.get(`SELECT id, username, name, avatar FROM users WHERE id = ?`, [req.user.id], (e, u) => res.json(u));
});

app.post('/api/profile', auth, upload.single('avatar'), (req, res) => {
  const { name } = req.body;
  const avatar = req.file ? '/uploads/' + req.file.filename : null;
  db.run(`UPDATE users SET name = COALESCE(?, name), avatar = COALESCE(?, avatar) WHERE id = ?`,
    [name, avatar, req.user.id], () => res.json({ ok: true }));
});

app.get('/api/rooms', auth, (req, res) => {
  db.all(`SELECT r.id, r.name, r.code FROM rooms r
          JOIN room_members m ON m.room_id = r.id WHERE m.user_id = ?`,
    [req.user.id], (e, rows) => res.json(rows));
});

app.post('/api/rooms/join', auth, (req, res) => {
  const { code } = req.body;
  db.get(`SELECT * FROM rooms WHERE code = ?`, [code], (e, room) => {
    if (!room) return res.status(404).json({ error: 'Комната не найдена' });
    db.run(`INSERT OR IGNORE INTO room_members (room_id, user_id) VALUES (?, ?)`,
      [room.id, req.user.id], () => res.json(room));
  });
});

app.post('/api/rooms/create', auth, (req, res) => {
  const { name, code } = req.body;
  if (!name || !code) return res.status(400).json({ error: 'Нужны имя и код' });
  db.run(`INSERT INTO rooms (name, code) VALUES (?, ?)`, [name, code.toUpperCase()], function (err) {
    if (err) return res.status(400).json({ error: 'Код занят' });
    db.run(`INSERT INTO room_members (room_id, user_id) VALUES (?, ?)`, [this.lastID, req.user.id]);
    res.json({ id: this.lastID, name, code: code.toUpperCase() });
  });
});

app.get('/api/rooms/:id/messages', auth, (req, res) => {
  db.all(`SELECT m.*, u.name AS author_name FROM messages m
          JOIN users u ON u.id = m.from_id
          WHERE m.room_id = ? ORDER BY m.created_at ASC`, [req.params.id],
    (e, rows) => res.json(rows));
});

const online = new Map();
io.use((socket, next) => {
  try { socket.user = jwt.verify(socket.handshake.auth.token, SECRET); next(); }
  catch { next(new Error('auth')); }
});

io.on('connection', (socket) => {
  online.set(socket.user.id, socket.id);
  socket.on('join_room', (roomId) => socket.join('room_' + roomId));
  socket.on('room_message', ({ roomId, text }) => {
    if (!text?.trim()) return;
    db.run(`INSERT INTO messages (room_id, from_id, text) VALUES (?, ?, ?)`,
      [roomId, socket.user.id, text], function () {
        db.get(`SELECT name, avatar FROM users WHERE id = ?`, [socket.user.id], (e, u) => {
          const msg = {
            id: this.lastID, room_id: roomId, from_id: socket.user.id,
            text, author_name: u.name, avatar: u.avatar,
            created_at: new Date().toISOString()
          };
          io.to('room_' + roomId).emit('room_message', msg);
        });
      });
  });
  socket.on('disconnect', () => online.delete(socket.user.id));
});

app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public/index.html')));

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => console.log('http://localhost:' + PORT));
