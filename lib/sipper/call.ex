defmodule Sipper.Call do
  @moduledoc """
  Opaque managed call handle.

  The account pins the handle to one incarnation. A reused name or a restarted
  account cannot revive the handle.
  """

  @enforce_keys [:account, :incarnation, :ref]
  defstruct [:account, :incarnation, :ref, :flow, :account_aor]

  @opaque t :: %__MODULE__{
            account: pid(),
            incarnation: reference(),
            ref: reference(),
            flow: pid() | nil,
            account_aor: binary() | nil
          }

  @type cancellation ::
          :setup_timeout
          | :ring_timeout
          | :local
          | :media_failed
          | :owner_down
          | :closing
          | {:failed, Sipper.Error.t()}
  @type cleanup ::
          :no_request
          | :final_acked
          | :remote_bye
          | :cancelled
          | {:bye, :confirmed | :gone, :unchallenged | :retried}
          | {:failed | :unconfirmed, Sipper.Error.t()}
  @type cause :: cancellation() | :remote | :session_expired
  @type phase :: :preview | :reliable | :final
  @type leg :: binary()
  @type event ::
          {:progress, leg() | nil, 100..199}
          | {:reliable, leg(), pos_integer()}
          | {:answer, leg(), Sipper.Exchange.t(), phase(), Sipper.Exchange.description()}
          | {:answer_confirmed, leg(), Sipper.Exchange.t(), :reliable | :final}
          | {:offer, leg(), Sipper.Exchange.t(),
             :prack | :ack | :update_response | :invite_response, Sipper.Exchange.description(),
             integer()}
          | {:change, leg(), Sipper.Exchange.t(), :committed | {:failed, Sipper.Error.t()}}
          | {:target_changed, leg(), non_neg_integer()}
          | {:connected, leg()}
          | {:session, :disabled}
          | {:session, :local | :remote, pos_integer(), integer()}
          | {:transfer, Sipper.Transfer.event()}
          | {:ending, cause()}
          | {:ended, cause(), cleanup()}

  @typedoc """
  A managed call event. The account sends these messages to the owner.
  When a separate responder is configured, it receives the offers it must
  answer in this same envelope. Forwarding a message does not grant control.
  """
  @type message :: {:sipper_call, t(), event()}

  @typedoc """
  A fallback request sent as `{:sipper_fallback, call, event}` to the
  configured fallback process when a decline answer is needed.
  """
  @type fallback_event ::
          {:decline_needed, leg(), Sipper.Exchange.t(), Sipper.Exchange.description(), integer()}

  # The account or the withdrawing attempt sets this one-way flag. The worker and endpoint
  # read it before a signed retry or accepting delayed answer. Mandatory
  # declines, retransmitted ACKs and private BYEs still have to be sent.
  @type action :: :accept | :retry | :cleanup
  @doc false
  @spec allowed?(boolean(), action()) :: boolean()
  def allowed?(_, :cleanup), do: true
  def allowed?(true, _), do: false
  def allowed?(false, _), do: true

  @doc false
  @spec may_send?(reference() | nil, action()) :: boolean()
  def may_send?(nil, _), do: true
  def may_send?(ref, action), do: allowed?(:atomics.get(ref, 1) == 1, action)

  @doc false
  @spec intent(term(), Sipper.CallCancellation.intent()) ::
          :keep | {:send, Sipper.CallCancellation.intent()}
  def intent(nil, cause), do: {:send, cause}
  def intent(_, _), do: :keep

  @doc false
  @spec authorize(t() | nil, t(), pid(), pid()) :: :ok | :stale_handle | :not_owner
  def authorize(current, submitted, caller, owner) do
    cond do
      current != submitted -> :stale_handle
      caller != owner -> :not_owner
      true -> :ok
    end
  end

  @doc false
  @spec new(pid(), reference(), reference()) :: t()
  def new(account, incarnation, ref),
    do: %__MODULE__{account: account, incarnation: incarnation, ref: ref}
end

defimpl Inspect, for: Sipper.Call do
  def inspect(call, _opts) do
    "#Sipper.Call<account=#{inspect(call.account)} ref=#{inspect(call.ref)}>"
  end
end
