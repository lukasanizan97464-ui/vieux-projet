const passport = require('passport');
const LocalStrategy = require('passport-local').Strategy;
const bcrypt = require('bcrypt');
const db = require('./db');

passport.use(new LocalStrategy(async (username, password, done) => {
  try {
    const row = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
    if (!row) return done(null, false, { message: 'Utilisateur introuvable' });
    const match = await bcrypt.compare(password, row.password_hash);
    if (!match) return done(null, false, { message: 'Mot de passe incorrect' });
    return done(null, { id: row.id, username: row.username });
  } catch (err) {
    return done(err);
  }
}));

passport.serializeUser((user, done) => done(null, user.id));
passport.deserializeUser((id, done) => {
  try {
    const row = db.prepare('SELECT id, username FROM users WHERE id = ?').get(id);
    if (!row) return done(null, false);
    return done(null, row);
  } catch (err) {
    return done(err);
  }
});

module.exports = passport;
