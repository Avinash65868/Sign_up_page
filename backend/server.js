const express = require("express");
const mysql = require("mysql2");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const bodyParser = require("body-parser");
const cors = require("cors");

const app = express();
app.use(cors());
app.use(bodyParser.json());

const SECRET_KEY = "mysecretkey123"; 

// Database connection
const db = mysql.createConnection({
  host: "localhost",
  user: "root",      
  password: "Avinash@943", 
  database: "user_auth_db"
});

db.connect(err => {
  if (err) throw err;
  console.log("MySQL is Connected...");
});

// 1. User Registration
app.post("/api/register", async (req, res) => {
  const { username, email, password } = req.body;
 
  //Insufficient fields provided in payload
  if (!username || !email || !password) {
    return res.status(400).json({ message: "All fields  are required" });
  }

  const hashPassword = await bcrypt.hash(password, 10);
  //DB query to insert data
  db.query(
    "INSERT INTO users (username, email, password) VALUES (?, ?, ?)",
    [username, email, hashPassword],
    (err, result) => {
      if (err) {
        return res.status(500).json({ message: "User already exists / DB Error", error: err });
      }
      res.json({ message: "User registered successfully!" });
    }
  );
});

//2 User Login
app.post("/api/login", (req, res) => {
  const { username, password } = req.body;
  
  //To search for user in DB
  db.query("SELECT * FROM users WHERE username = ?", [username], async (err, results) => {
    if (err) return res.status(500).json({ error: err });
    if (results.length === 0) return res.status(401).json({ message: "User not found" });

    const user = results[0];
    const isMatch = await bcrypt.compare(password, user.password);

    if (!isMatch) return res.status(401).json({ message: "Invalid credentials" });

    const token = jwt.sign({ id: user.id, username: user.username }, SECRET_KEY, { expiresIn: "1h" });

    res.json({ message: "Login successful", token });
  });
});

//3 Forgot Password
app.post("/api/forgot-password", (req, res) => {
  const { email, newPassword } = req.body;

  if (!email || !newPassword) {
    return res.status(400).json({ message: "Email & new password required" });
  }

  const hashPassword = bcrypt.hashSync(newPassword, 10);

  db.query(
    "UPDATE users SET password = ? WHERE email = ?",
    [hashPassword, email],
    (err, result) => {
      if (err) return res.status(500).json({ error: err });
      if (result.affectedRows === 0) {
        return res.status(404).json({ message: "Email not found" });
      }
      res.json({ message: "Password reset successful!" });
    }
  );
});

app.listen(5000, () => console.log("Server running on http://localhost:5000"));
