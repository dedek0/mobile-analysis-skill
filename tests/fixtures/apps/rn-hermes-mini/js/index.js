const api = "https://api.example.com/v1/items/55";
const graphql = "https://api.example.com/graphql";
const op = `query GetItem($id: ID!) { item(id: $id) { id owner } }`;
const initial = Linking.getInitialURL();
eval(initial);
const token = AsyncStorage.getItem("auth_token");
console.log(token);
if (user.isPremium) { unlockPremium(); }
