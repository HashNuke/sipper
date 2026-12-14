defmodule Sipper.Invitation do
  @moduledoc """
  Opaque incoming attempt on a pinned account. The reported From header
  is supplied by the caller. A UDP address does not verify its identity.
  """
  alias Sipper.Error
  @derive {Inspect, only: [:ref]}
  @enforce_keys [:account, :endpoint, :ref]
  defstruct @enforce_keys
  @opaque t :: %__MODULE__{account: pid(), endpoint: pid(), ref: reference()}
  @type peer :: {:inet.ip4_address(), 1..65_535}
  @type admission :: %{
          attempt: reference(),
          target: binary(),
          reported_from: binary(),
          peer: peer(),
          transport: :udp,
          verified_identity: nil,
          offer: {binary(), binary()},
          deadline: integer()
        }
  @type reason :: :busy | :declined | :expired | :cancelled | :owner_down | :closing
  @type event :: {:ending, reason()} | {:ended, reason(), :final_sent | :unconfirmed}
  @type message :: {:sipper_incoming, t(), admission()} | {:sipper_invitation, t(), event()}
  @type result :: :ok | {:error, Error.t()}
  @type action :: :ring | :busy | :declined

  @doc false
  @spec command(t(), action()) :: result()
  def command(%__MODULE__{account: ua, endpoint: ep} = i, action) do
    if Process.alive?(ua) and Process.alive?(ep) do
      GenServer.call(ep, {:invitation, i, action}, 1000)
    else
      {:error, Error.new(:stale_handle, :invite)}
    end
  catch
    :exit, _ -> {:error, Error.new(:admission_unknown, :invite, correlation: i.ref)}
  end
end
