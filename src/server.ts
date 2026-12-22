import { boot } from "./app";
import { loadConfig } from "./config";

const config = loadConfig();
const service = await boot({ config });
const port = Number(process.env.PORT ?? 8080);
Bun.serve({ port, hostname: "0.0.0.0", fetch: service.app.fetch });
console.log(
  JSON.stringify({
    msg: "auth listening",
    port,
    publicUrl: config.publicUrl,
    google: Boolean(config.google),
    magicLink: Boolean(service.email),
    clients: service.sync.upserted,
    disabledClients: service.sync.disabled,
  }),
);
