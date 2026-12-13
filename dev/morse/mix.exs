defmodule SipperMorse.MixProject do
  use Mix.Project

  def project do
    [app: :sipper_morse, version: "0.1.0", deps: [{:sipper, path: "../.."}]]
  end
end
