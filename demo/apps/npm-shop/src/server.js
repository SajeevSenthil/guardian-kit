const args = require("minimist")(process.argv.slice(2), { default: { port: 3000 } });
const { createApp } = require("./app");

createApp().listen(args.port, () => console.log(`npm-shop on ${args.port}`));
