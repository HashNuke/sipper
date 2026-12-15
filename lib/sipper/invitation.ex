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
          reported_to: binary(),
          reported_from: binary(),
          peer: peer(),
          transport: :udp | :tls,
          verified_identity: binary() | nil,
          offer: {binary(), binary()},
          deadline: integer()
        }
  @type reason ::
          :busy
          | :declined
          | :expired
          | :cancelled
          | :owner_down
          | :closing
          | :local
          | :remote
          | :ack_timeout
          | {:failed, Error.t()}
  @type outcome :: :final_sent | :remote_bye | :bye_confirmed | :unconfirmed
  @type event ::
          :assigned | :accepted | :connected | {:ending, reason()} | {:ended, reason(), outcome()}
  @type message :: {:sipper_incoming, t(), admission()} | {:sipper_invitation, t(), event()}
  @type result :: :ok | {:error, Error.t()}
  @type action :: :ring | :busy | :declined | {:assign, pid()} | {:accept, binary()} | :hangup

  @doc false
  @spec new(pid(), pid()) :: t()
  def new(account, endpoint),
    do: %__MODULE__{account: account, endpoint: endpoint, ref: make_ref()}

  @doc false
  @spec correlation(t()) :: reference()
  def correlation(%__MODULE__{ref: ref}), do: ref

  @doc false
  @spec account(t()) :: pid()
  def account(%__MODULE__{account: account}), do: account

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
