const express = require("express");
const jwt = require("jsonwebtoken");
const template = require("lodash/template");
const moment = require("moment");
const { priceOf } = require("./prices");

const app = express();
const page = template("<h1><%- name %></h1><p><%- price %> on <%- day %></p>");

app.get("/product/:name", async (req, res) => {
  jwt.verify(req.headers.authorization || "", process.env.JWT_SECRET);
  const price = await priceOf(req.params.name);
  res.send(page({ name: req.params.name, price, day: moment().format("D MMMM") }));
});

app.listen(3000);
