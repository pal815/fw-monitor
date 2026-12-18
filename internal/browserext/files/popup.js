document.addEventListener("DOMContentLoaded", () => {
  const statusEl = document.getElementById("status");
  const sentEl = document.getElementById("sentCount");
  const dnsEl = document.getElementById("dnsCount");
  const listEl = document.getElementById("recentList");

  chrome.runtime.sendMessage({ type: "getStatus" }, (resp) => {
    if (chrome.runtime.lastError || !resp) {
      statusEl.className = "status err";
      statusEl.textContent = "확장 백그라운드 응답 없음";
      return;
    }

    if (resp.connected) {
      statusEl.className = "status ok";
      statusEl.textContent = "FW-Monitor 연결됨 (127.0.0.1:47891)";
    } else {
      statusEl.className = "status err";
      statusEl.textContent = "FW-Monitor 미실행 (모니터링을 시작해 주세요)";
    }

    sentEl.textContent = String(resp.sentCount || 0);
    dnsEl.textContent = String(resp.dnsCount || 0);

    const recent = resp.recent || [];
    listEl.innerHTML = "";
    if (recent.length === 0) {
      const li = document.createElement("li");
      li.className = "empty";
      li.textContent = "아직 차단된 요청이 없습니다.";
      listEl.appendChild(li);
      return;
    }

    for (const item of recent) {
      const li = document.createElement("li");
      const meta = document.createElement("div");
      meta.className = "meta";
      meta.textContent = `${item.time} | ${item.error}${item.ip ? " | " + item.ip : ""}`;
      const urlDiv = document.createElement("div");
      urlDiv.textContent = item.url;
      li.appendChild(meta);
      li.appendChild(urlDiv);
      listEl.appendChild(li);
    }
  });
});
