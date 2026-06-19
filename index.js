const express = require('express');
const session = require('express-session');
const path = require('path');
const bcrypt = require('bcrypt');
const fs = require('fs');

const logger = require('./logger');
const db = require('./db');
const passport = require('./auth');

const app = express();
const PORT = process.env.PORT || 3000;

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

app.use(session({
  secret: 'change_this_secret',
  resave: false,
  saveUninitialized: false
}));
app.use(passport.initialize());
app.use(passport.session());

// Middleware pour vérifier auth
function ensureAuthenticated(req, res, next) {
  if (req.isAuthenticated()) return next();
  res.redirect('/login');
}

// Routes
app.get('/', (req, res) => {
  if (req.isAuthenticated()) return res.redirect('/dashboard');
  res.render('index');
});

app.get('/register', (req, res) => res.render('register', { error: null }));
app.post('/register', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.render('register', { error: 'Remplis tous les champs' });
  try {
    const hash = await bcrypt.hash(password, 10);
    const stmt = db.prepare('INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)');
    stmt.run(username, hash, new Date().toISOString());
    logger.info(`Nouvel utilisateur créé: ${username}`);
    res.redirect('/login');
  } catch (err) {
    logger.error(`Erreur enregistrement utilisateur: ${err.message}`);
    const msg = err.message.includes('UNIQUE') ? 'Nom d’utilisateur déjà pris' : 'Erreur serveur';
    res.render('register', { error: msg });
  }
});

app.get('/login', (req, res) => res.render('login', { error: null }));
app.post('/login',
  passport.authenticate('local', {
    failureRedirect: '/login',
    failureMessage: true
  }),
  (req, res) => {
    logger.info(`Connexion réussie: ${req.user.username}`);
    res.redirect('/dashboard');
  }
);

app.get('/dashboard', ensureAuthenticated, (req, res) => {
  res.render('dashboard', { user: req.user });
});

app.get('/logout', (req, res, next) => {
  const username = req.user ? req.user.username : 'inconnu';
  req.logout(err => {
    if (err) return next(err);
    logger.info(`Déconnexion: ${username}`);
    res.redirect('/');
  });
});

// Simple API route example (protégée)
app.get('/api/profile', ensureAuthenticated, (req, res) => {
  res.json({ id: req.user.id, username: req.user.username });
});

app.listen(PORT, () => {
  logger.info(`Serveur démarré sur http://localhost:${PORT}`);
  console.log(`Server listening on http://localhost:${PORT}`);
});
