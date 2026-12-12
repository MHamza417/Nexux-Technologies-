import axios from "axios";

const API_URL = import.meta.env.VITE_API_URL
  ? `${import.meta.env.VITE_API_URL.replace(/\/+$/, '')}/api/projects/`
  : "/api/projects/";

export const getProjects = async () => {
  const response = await axios.get(API_URL);
  return response.data;
};