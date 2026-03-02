const express = require("express");
const expSession = require("express-session");
const mongoose = require("mongoose");
const passport = require("passport");
const bodyParser = require("body-parser");
const LocalStrategy = require("passport-local");
const User = require("./models/user");

// OWASP deps
const mongoSanitize = require("express-mongo-sanitize");
const rateLimit = require("express-rate-limit");
const xss = require("xss-clean");
const helmet = require("helmet");

const app = express();

// =======================
// Database
// =======================
mongoose.connect("mongodb://127.0.0.1:27017/auth_demo");

// =======================
// App / View / Static
// =======================
app.set("view engine", "ejs");
app.use(express.static("public"));

// =======================
// Body parsing (with DOS protection)
// =======================
app.use(bodyParser.urlencoded({ extended: true, limit: "10kb" }));
app.use(bodyParser.json({ limit: "10kb" }));

// =======================
// Sessions
// =======================
app.use(
  expSession({
    secret: "mysecret",
    resave: false,
    saveUninitialized: true,
    cookie: {
      httpOnly: true,
      secure: false, // set true only if HTTPS
      maxAge: 1000 * 60 * 60, // 1 hour
    },
  })
);

// =======================
// Passport
// =======================
app.use(passport.initialize());
app.use(passport.session());

passport.use(new LocalStrategy(User.authenticate()));
passport.serializeUser(User.serializeUser());
passport.deserializeUser(User.deserializeUser());

// =======================
// OWASP
// =======================
app.use(helmet());        // Security headers
app.use(mongoSanitize()); // NoSQL injection protection
app.use(xss());           // XSS sanitization

// Rate limiting (brute force / DOS)
const limit = rateLimit({
  windowMs: 60 * 60 * 1000, // 1 hour
  max: 100,
  message: "Too many requests",
});
app.use("/login", limit);
app.use("/register", limit);

// =======================
// Routes
// =======================
app.get("/", (req, res) => {
  res.render("home");
});

app.get("/userprofile", (req, res) => {
  res.render("userprofile");
});

// Auth Routes
app.get("/login", (req, res) => {
  res.render("login");
});

app.post(
  "/login",
  passport.authenticate("local", {
    successRedirect: "/userprofile",
    failureRedirect: "/login",
  })
);

app.get("/register", (req, res) => {
  res.render("register", {
    errors: null,
    username: "",
    email: "",
    phone: "",
  });
});

app.post("/register", (req, res) => {
  const { username, email, phone, password } = req.body;

  const errors = {};

  // Basic validation (matches your assignment goal)
  if (!username || username.trim().length < 4) {
    errors.username = "username must be at least 4 characters.";
  }

  if (!password || password.length < 8) {
    errors.password = "password must be at least 8 characters.";
  } else if (!/\d/.test(password)) {
    errors.password = "password must include at least 1 number.";
  }

  if (Object.keys(errors).length) {
    return res.render("register", { errors, username, email, phone });
  }

  User.register(new User({ username, email, phone }), password, (err) => {
    if (err) {
      console.log(err);
      return res.render("register", {
        errors: { general: "registration failed." },
        username,
        email,
        phone,
      });
    }

    passport.authenticate("local")(req, res, function () {
      res.redirect("/login");
    });
  });
});

app.get("/logout", (req, res, next) => {
  // Passport >=0.6 requires callback
  req.logout(function (err) {
    if (err) return next(err);
    res.redirect("/");
  });
});

// Optional auth middleware (kept)
function isLoggedIn(req, res, next) {
  if (req.isAuthenticated()) return next();
  res.redirect("/login");
}

// =======================
// Server
// =======================
app.listen(process.env.PORT || 3000, function (err) {
  if (err) console.log(err);
  else console.log("Server Started At Port 3000");
});