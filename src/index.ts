export default {
  fetch(): Response {
    return Response.json({ lab: "Sentinel", version: "0.0.1", status: "online", deployment: "GitHub CI/CD", ai: false });
  },
};
