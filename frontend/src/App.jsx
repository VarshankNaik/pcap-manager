import { BrowserRouter, Routes, Route } from "react-router-dom";
import { ModeProvider }      from "./context/ModeContext";
import Navbar                from "./components/shared/Navbar";
import Home                  from "./pages/Home";
import ForensicDashboard     from "./pages/ForensicDashboard";
import CasesList             from "./pages/CasesList";

export default function App() {
  return (
    <ModeProvider>
      <BrowserRouter>
        <div className="grid-bg" />
        <Navbar />
        <Routes>
          <Route path="/"         element={<Home />} />
          <Route path="/forensic" element={<ForensicDashboard />} />
          <Route path="/cases"    element={<CasesList />} />
        </Routes>
      </BrowserRouter>
    </ModeProvider>
  );
}
