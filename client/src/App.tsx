import { Redirect, Route, Switch } from "wouter";
import EncryptionPrototypePage from "./pages/EncryptionPrototypePage";
import NotFound from "./pages/NotFound";

export default function App() {
  return (
    <Switch>
      <Route path="/" component={EncryptionPrototypePage} />
      <Route path="/encrypt-prototype" component={EncryptionPrototypePage} />
      <Route path="/404" component={NotFound} />
      <Route>
        <Redirect to="/404" />
      </Route>
    </Switch>
  );
}
