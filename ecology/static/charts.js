const chart = document.querySelector("#index-chart");

if (chart) {
  const selector = document.querySelector("#chart-mode");
  const history = JSON.parse(chart.dataset.history).slice(-12);
  const methods = [
    ["replica", "#416aa3"],
    ["ec", "#087866"],
    ["tier", "#a16025"],
  ];

  function drawHistory() {
    const width = chart.clientWidth;
    const height = 230;
    const density = window.devicePixelRatio || 1;
    const score = (entry, key) => {
      const value = entry.indexes[key];
      return value !== null && selector.value === "toxicity" ? 100 - value : value;
    };
    chart.width = width * density;
    chart.height = height * density;
    const context = chart.getContext("2d");
    context.scale(density, density);
    const left = 38;
    const top = 12;
    const span = Math.max(1, width - left - 21);
    const plot = height - top - 37;
    const x = (index) => left + span * (history.length <= 1 ? 0.5 : index / (history.length - 1));
    const y = (score) => top + (100 - score) * plot / 100;

    context.font = "12px system-ui";
    for (const value of [0, 25, 50, 75, 100]) {
      const position = y(value);
      context.textAlign = "right";
      context.fillStyle = "#476267";
      context.fillText(String(value), left - 7, position + 4);
      context.strokeStyle = "#dce6e3";
      context.lineWidth = 1;
      context.beginPath();
      context.moveTo(left, position);
      context.lineTo(left + span, position);
      context.stroke();
    }
    const step = Math.max(1, Math.ceil(history.length / Math.max(2, Math.floor(span / 75))));
    context.textAlign = "center";
    history.forEach((point, index) => {
      if (index % step === 0 && (index === 0 || index <= history.length - step)) {
        const label = point.date.slice(5).split("-").reverse().join(".");
        context.fillText(label, x(index), height - 11);
      }
    });

    for (const [method, color] of methods) {
      context.strokeStyle = color;
      context.fillStyle = color;
      context.lineWidth = 2;
      context.beginPath();
      let started = false;
      history.forEach((point, index) => {
        const value = score(point, method);
        if (value === null) {
          started = false;
          return;
        }
        if (started) context.lineTo(x(index), y(value));
        else context.moveTo(x(index), y(value));
        started = true;
      });
      context.stroke();
      history.forEach((point, index) => {
        const value = score(point, method);
        if (value !== null) {
          context.beginPath();
          context.arc(x(index), y(value), 3.5, 0, 2 * Math.PI);
          context.fill();
        }
      });
    }
  }

  drawHistory();
  selector.addEventListener("change", drawHistory);
  window.addEventListener("resize", drawHistory);
}
