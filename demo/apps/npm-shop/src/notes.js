const marked = require("marked");

// product notes are written in Markdown
exports.toHtml = (text) => marked(text, { headerIds: false });
