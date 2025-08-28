const jwt = require("jsonwebtoken");
const Note = require("../models/Note");

const secret = process.env.JWT_SECRET;
const expiration = "2h";

module.exports = {
  authMiddleware: function (req, res, next) {
    let token = req.body.token || req.query.token || req.headers.authorization;

    if (req.headers.authorization) {
      token = token.split(" ").pop().trim();
    }

    if (!token) {
      return res
        .status(401)
        .json({ message: "You must be logged in to do that." });
    }

    try {
      const { data } = jwt.verify(token, secret, { maxAge: expiration });
      req.user = data;
    } catch {
      console.log("Invalid token");
      return res.status(401).json({ message: "Invalid token." });
    }

    next();
  },
  signToken: function ({ username, email, _id }) {
    const payload = { username, email, _id };

    return jwt.sign({ data: payload }, secret, { expiresIn: expiration });
  },

  userMiddleware: async function (req, res, next) {
    try {
      const note = await Note.findById(req.params.id);
      if (!note) {
        return res.status(404).json({ message: "No note found with this id!" });
      }
      if (req.user._id !== note.user.toString()) {
        return res
          .status(403)
          .json({ message: "User not authorized to edit this note" });
      }
      req.note = note;
      next();
    } catch (err) {
      res.status(500).json(err);
    }
  },
};
