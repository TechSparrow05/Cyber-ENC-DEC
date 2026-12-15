import net from 'node:net';

function waitForGateway() {
  const socket = net.connect(4000, '127.0.0.1', () => {
    socket.end();
    process.exit(0);
  });
  socket.on('error', () => {
    socket.destroy();
    setTimeout(waitForGateway, 200);
  });
}

waitForGateway();
