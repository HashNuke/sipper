defmodule ManagedMorse.MixProject do
  use Mix.Project

  @spec project() :: keyword()
  def project do
    [
      app: :managed_morse,
      version: "0.1.0",
      deps: [{:sipper, path: "../../.."}, {:ex_sdp, "1.2.0"}, {:membrane_rtp_plugin, "0.31.5"}]
    ]
  end
end
