const axios = require("axios");

exports.priceOf = async (name) => {
  const answer = await axios.get(process.env.PRICES + "/" + encodeURIComponent(name));
  return answer.data.price;
};
