import express from 'express';
import bcrypt from 'bcrypt';
import fs from 'fs/promises';
import path from 'path';
import { fileURLToPath } from 'url';

// --- Configuration ---
const PORT = 3000;
const SALT_ROUNDS = 10;

// ES Module equivalent of __dirname
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// --- NEW PATHS ---
// Use path.join to create platform-safe paths
const USERS_FILE = path.join(__dirname, 'data', 'users.json');
const PUBLIC_DIR = path.join(__dirname, 'public');

const app = express();

// --- Middleware ---
// To parse JSON request bodies
app.use(express.json());
// To parse URL-encoded form data
app.use(express.urlencoded({ extended: true }));

// --- NEW: Serve static files ---
// This tells Express to automatically serve all files
// from the 'public' directory (e.g., index.html)
app.use(express.static(PUBLIC_DIR));

// --- Helper Functions ---

/**
 * Reads the users from the JSON file.
 * Returns an empty array if the file doesn't exist.
 */
async function readUsers() {
  try {
    // Read from the new /data/users.json path
    const data = await fs.readFile(USERS_FILE, 'utf-8');
    return JSON.parse(data);
  } catch (error) {
    // If file doesn't exist or is empty, start with an empty array
    if (error.code === 'ENOENT') {
      return [];
    }
    console.error('Error reading users file:', error);
    return [];
  }
}

/**
 * Writes the given users array to the JSON file.
 */
async function writeUsers(users) {
  try {
    // Ensure the data directory exists
    await fs.mkdir(path.dirname(USERS_FILE), { recursive: true });
    // Write to the new /data/users.json path
    await fs.writeFile(USERS_FILE, JSON.stringify(users, null, 2), 'utf-8');
  } catch (error) {
    console.error('Error writing users file:', error);
  }
}

// --- API Endpoints ---
// (No changes to the logic of /signup or /login)

/**
 * [Signup Door]
 * Registers a new student.
 */
app.post('/signup', async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ message: 'Username and password are required.' });
  }

  const users = await readUsers();

  // Check if student already exists
  const existingUser = users.find(user => user.username === username);
  if (existingUser) {
    return res.status(409).json({ message: 'This student is already registered.' });
  }

  // Hash the password before saving
  const hashedPassword = await bcrypt.hash(password, SALT_ROUNDS);

  // Add new student
  users.push({
    username: username,
    password: hashedPassword
  });

  // Save the updated user list
  await writeUsers(users);

  res.status(201).json({ message: 'Student registered successfully! You can now log in.' });
});

/**
 * [Login Door]
 * Logs in an existing student.
 */
app.post('/login', async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ message: 'Username and password are required.' });
  }

  const users = await readUsers();

  // Find the student
  const user = users.find(user => user.username === username);
  if (!user) {
    return res.status(401).json({ message: 'Invalid username or password.' });
  }

  // Check the password
  const isMatch = await bcrypt.compare(password, user.password);

  if (isMatch) {
    // Passwords match!
    res.status(200).json({ message: `Welcome, ${username}! Access granted.` });
  } else {
    // Passwords don't match
    res.status(401).json({ message: 'Invalid username or password.' });
  }
});


// --- REMOVED app.get('/') ---
// We no longer need the app.get('/', ...) route because
// app.use(express.static(PUBLIC_DIR))
// automatically finds and serves 'index.html' when
// someone visits the root URL (http://localhost:3000).


// --- Start Server ---
app.listen(PORT, () => {
  console.log(`Gatekeeper App is listening on http://localhost:3000`);
});

