const { contextBridge, ipcRenderer } = require("electron");

if (window.location.protocol === "file:") {
  contextBridge.exposeInMainWorld("ZZDesktop", {
    pageReady: () => ipcRenderer.invoke("zz:page-ready"),
    scan: () => ipcRenderer.invoke("zz:scan"),
    retry: () => ipcRenderer.invoke("zz:retry"),
    connect: (url) => ipcRenderer.invoke("zz:connect", url),
    connectManual: (ip) => ipcRenderer.invoke("zz:connect-manual", ip),
    onEvent: (cb) => {
      const handler = (_, payload) => cb(payload);
      ipcRenderer.on("zz:event", handler);
      return () => ipcRenderer.removeListener("zz:event", handler);
    }
  });
}
