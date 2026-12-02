const { contextBridge, ipcRenderer } = require("electron");

if (window.location.protocol === "file:") {
  contextBridge.exposeInMainWorld("ZZDesktop", {
    pageReady: () => ipcRenderer.invoke("zz:page-ready"),
    scan: () => ipcRenderer.invoke("zz:scan"),
    retry: () => ipcRenderer.invoke("zz:retry"),
    connect: (url) => ipcRenderer.invoke("zz:connect", url),
    connectManual: (ip) => ipcRenderer.invoke("zz:connect-manual", ip),
    forgetLastServer: () => ipcRenderer.invoke("zz:forget-last"),
    onEvent: (cb) => {
      const handler = (_, payload) => cb(payload);
      ipcRenderer.on("zz:event", handler);
      return () => ipcRenderer.removeListener("zz:event", handler);
    }
  });
} else if (window.location.protocol === "https:") {
  contextBridge.exposeInMainWorld("ZZDesktopShell", {
    isDesktop: true,
    returnToDiscovery: () => ipcRenderer.send("zz:return-discovery")
  });
}
