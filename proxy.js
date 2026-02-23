const http = require("http");
const net = require("net");
const fs = require("fs");

// In-memory cache
let blacklist = [];

// helper to load the blacklist
function loadBlacklist() {
  try {
    const rawData = fs.readFileSync("./blacklist.json", "utf-8");
    blacklist = JSON.parse(rawData);
    console.log(
      `[SYSTEM] Blacklist loaded into RAM: ${blacklist.length} domains locked`,
    );
  } catch (error) {
    console.error(
      `[ERROR] Could not parse blacklist.json. Defaulting to empty array.`,
    );
    blacklist = [];
  }
}

// load the blacklist
loadBlacklist();

// policy engine (time constraint)
function shouldBlock(targetHostname) {
  // check current time
  const currentHour = new Date().getHours();
  const isWorkHours = currentHour >= 8 && currentHour < 17;

  if (!isWorkHours) {
    return false; // not in work hours, let traffic pass
  }

  // check the blacklist
  return blacklist.some((domain) => targetHostname.includes(domain));
}

const server = http.createServer((clientReq, clientRes) => {
  // get the destination url
  const parsedUrl = new URL(clientReq.url);

  // Unallowed traffic
  if (shouldBlock(parsedUrl.hostname)) {
    console.log(`[BLOCKED] Intercepted traffic to ${parsedUrl.hostname}`);
    clientRes.writeHead(200, { "content-type": "text/html" });
    clientRes.end(`
            <html>
                <body style="font-family: monospace; padding: 3rem; background: #1a1a1a; color: #00ff00; text-align: center;">
                    <h1>SYSTEM OVERRIDE</h1>
                    <p>Code is a liability. Focus on the architecture. Get back to building.</p>
                </body>
            </html>
        `);
    return;
  }

  // Allowed traffic
  console.log(`[ALLOWED] ${clientReq.method} ${clientReq.url}`);

  // parse the destination from incoming request
  const options = {
    hostname: parsedUrl.hostname,
    port: 80,
    path: parsedUrl.pathname + parsedUrl.search,
    method: clientReq.method,
    headers: clientReq.headers,
  };

  // create outgoing request
  const proxyReq = http.request(options, (proxyRes) => {
    // copy status code and headers from the real website
    clientRes.writeHead(proxyRes.statusCode, proxyRes.headers);
    // flow the website's response data directly to the browser
    proxyRes.pipe(clientRes);
  });

  proxyReq.on("error", (e) => {
    console.log(`[ERROR] ${e.message}`);
    clientRes.writeHead(500);
    console.log("Proxy Error!");
  });

  if (clientReq.method === "GET" || clientReq.method === "HEAD") {
    proxyReq.end();
  } else {
    clientReq.pipe(proxyReq); // Only pipe if there is data (like a POST request)
  }
});

server.on("connect", (clientReq, clientSocket, head) => {
  // 1. Extract domain from clientReq.url
  const [hostname, port] = clientReq.url.split(":");

  // 3. If Blocked: Destroy the clientSocket instantly.
  if (shouldBlock(hostname)) {
    console.log(`[BLOCKED] 🛑 Dropped HTTPS tunnel to ${hostname}`);
    clientSocket.write("HTTP/1.1 403 Forbidden\r\n\r\n"); // Optional: Tell the browser it was denied
    clientSocket.destroy();
    return;
  }
  // 4. If Allowed: Create a net.Socket to the destination, and .pipe() them together.
  const serverSocket = net.connect(port || 443, hostname, () => {
    // Log hostname
    console.log(`[ALLOWED] ${clientReq.method} ${hostname}`);

    // Tell the browser: "The blind tunnel is open, start sending encrypted data"
    clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");

    // Write the initial payload (if any) to the server
    serverSocket.write(head);

    // PIPE: Connect the two raw sockets together.
    // Water flows both ways automatically.
    serverSocket.pipe(clientSocket);
    clientSocket.pipe(serverSocket);

    serverSocket.on("error", (e) => {
      console.log(`[TCP ERROR] ${hostname}: ${e.message}`);
      clientSocket.end();
    });

    serverSocket.on("error", (e) => {
      serverSocket.end();
    });
  });
});

const PORT = 9898;
server.listen(PORT, () => {
  console.log(`Skeleton proxy running at at http://localhost:${PORT}`);
});
