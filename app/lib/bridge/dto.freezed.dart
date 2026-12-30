// GENERATED CODE - DO NOT MODIFY BY HAND
// coverage:ignore-file
// ignore_for_file: type=lint, type=warning, deprecated_member_use, deprecated_member_use_from_same_package
// ignore_for_file: unused_element, deprecated_member_use, deprecated_member_use_from_same_package, use_function_type_syntax_for_parameters, unnecessary_const, avoid_init_to_null, invalid_override_different_default_values_named, prefer_expression_function_bodies, annotate_overrides, invalid_annotation_target, unnecessary_question_mark

part of 'dto.dart';

// **************************************************************************
// FreezedGenerator
// **************************************************************************

// GENERATED CODE - DO NOT MODIFY BY HAND
// dart format off
T _$identity<T>(T value) => value;
/// @nodoc
mixin _$FfiItemRef {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is FfiItemRef);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'FfiItemRef()';
}


}

/// @nodoc
class $FfiItemRefCopyWith<$Res>  {
$FfiItemRefCopyWith(FfiItemRef _, $Res Function(FfiItemRef) __);
}


/// Adds pattern-matching-related methods to [FfiItemRef].
extension FfiItemRefPatterns on FfiItemRef {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( FfiItemRef_Entry value)?  entry,TResult Function( FfiItemRef_Folder value)?  folder,required TResult orElse(),}){
final _that = this;
switch (_that) {
case FfiItemRef_Entry() when entry != null:
return entry(_that);case FfiItemRef_Folder() when folder != null:
return folder(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( FfiItemRef_Entry value)  entry,required TResult Function( FfiItemRef_Folder value)  folder,}){
final _that = this;
switch (_that) {
case FfiItemRef_Entry():
return entry(_that);case FfiItemRef_Folder():
return folder(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( FfiItemRef_Entry value)?  entry,TResult? Function( FfiItemRef_Folder value)?  folder,}){
final _that = this;
switch (_that) {
case FfiItemRef_Entry() when entry != null:
return entry(_that);case FfiItemRef_Folder() when folder != null:
return folder(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( String id)?  entry,TResult Function( String path)?  folder,required TResult orElse(),}) {final _that = this;
switch (_that) {
case FfiItemRef_Entry() when entry != null:
return entry(_that.id);case FfiItemRef_Folder() when folder != null:
return folder(_that.path);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( String id)  entry,required TResult Function( String path)  folder,}) {final _that = this;
switch (_that) {
case FfiItemRef_Entry():
return entry(_that.id);case FfiItemRef_Folder():
return folder(_that.path);}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( String id)?  entry,TResult? Function( String path)?  folder,}) {final _that = this;
switch (_that) {
case FfiItemRef_Entry() when entry != null:
return entry(_that.id);case FfiItemRef_Folder() when folder != null:
return folder(_that.path);case _:
  return null;

}
}

}

/// @nodoc


class FfiItemRef_Entry extends FfiItemRef {
  const FfiItemRef_Entry({required this.id}): super._();
  

 final  String id;

/// Create a copy of FfiItemRef
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$FfiItemRef_EntryCopyWith<FfiItemRef_Entry> get copyWith => _$FfiItemRef_EntryCopyWithImpl<FfiItemRef_Entry>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is FfiItemRef_Entry&&(identical(other.id, id) || other.id == id));
}


@override
int get hashCode {
    return Object.hash(runtimeType,id);
}

@override
String toString() {
    return 'FfiItemRef.entry(id: $id)';
}


}

/// @nodoc
abstract mixin class $FfiItemRef_EntryCopyWith<$Res> implements $FfiItemRefCopyWith<$Res> {
  factory $FfiItemRef_EntryCopyWith(FfiItemRef_Entry value, $Res Function(FfiItemRef_Entry) _then) = _$FfiItemRef_EntryCopyWithImpl;
@useResult
$Res call({
 String id
});




}
/// @nodoc
class _$FfiItemRef_EntryCopyWithImpl<$Res>
    implements $FfiItemRef_EntryCopyWith<$Res> {
  _$FfiItemRef_EntryCopyWithImpl(this._self, this._then);

  final FfiItemRef_Entry _self;
  final $Res Function(FfiItemRef_Entry) _then;

/// Create a copy of FfiItemRef
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? id = null,}) {
  return _then(FfiItemRef_Entry(
id: null == id ? _self.id : id // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class FfiItemRef_Folder extends FfiItemRef {
  const FfiItemRef_Folder({required this.path}): super._();
  

 final  String path;

/// Create a copy of FfiItemRef
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$FfiItemRef_FolderCopyWith<FfiItemRef_Folder> get copyWith => _$FfiItemRef_FolderCopyWithImpl<FfiItemRef_Folder>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is FfiItemRef_Folder&&(identical(other.path, path) || other.path == path));
}


@override
int get hashCode {
    return Object.hash(runtimeType,path);
}

@override
String toString() {
    return 'FfiItemRef.folder(path: $path)';
}


}

/// @nodoc
abstract mixin class $FfiItemRef_FolderCopyWith<$Res> implements $FfiItemRefCopyWith<$Res> {
  factory $FfiItemRef_FolderCopyWith(FfiItemRef_Folder value, $Res Function(FfiItemRef_Folder) _then) = _$FfiItemRef_FolderCopyWithImpl;
@useResult
$Res call({
 String path
});




}
/// @nodoc
class _$FfiItemRef_FolderCopyWithImpl<$Res>
    implements $FfiItemRef_FolderCopyWith<$Res> {
  _$FfiItemRef_FolderCopyWithImpl(this._self, this._then);

  final FfiItemRef_Folder _self;
  final $Res Function(FfiItemRef_Folder) _then;

/// Create a copy of FfiItemRef
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? path = null,}) {
  return _then(FfiItemRef_Folder(
path: null == path ? _self.path : path // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc
mixin _$PyxisEvent {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PyxisEvent);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PyxisEvent()';
}


}

/// @nodoc
class $PyxisEventCopyWith<$Res>  {
$PyxisEventCopyWith(PyxisEvent _, $Res Function(PyxisEvent) __);
}


/// Adds pattern-matching-related methods to [PyxisEvent].
extension PyxisEventPatterns on PyxisEvent {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( PyxisEvent_Progress value)?  progress,TResult Function( PyxisEvent_WindowHidden value)?  windowHidden,TResult Function( PyxisEvent_LockedInBackground value)?  lockedInBackground,TResult Function( PyxisEvent_FileDrop value)?  fileDrop,TResult Function( PyxisEvent_SharedWaiting value)?  sharedWaiting,TResult Function( PyxisEvent_VaultFileReplaced value)?  vaultFileReplaced,TResult Function( PyxisEvent_VaultRepaired value)?  vaultRepaired,required TResult orElse(),}){
final _that = this;
switch (_that) {
case PyxisEvent_Progress() when progress != null:
return progress(_that);case PyxisEvent_WindowHidden() when windowHidden != null:
return windowHidden(_that);case PyxisEvent_LockedInBackground() when lockedInBackground != null:
return lockedInBackground(_that);case PyxisEvent_FileDrop() when fileDrop != null:
return fileDrop(_that);case PyxisEvent_SharedWaiting() when sharedWaiting != null:
return sharedWaiting(_that);case PyxisEvent_VaultFileReplaced() when vaultFileReplaced != null:
return vaultFileReplaced(_that);case PyxisEvent_VaultRepaired() when vaultRepaired != null:
return vaultRepaired(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( PyxisEvent_Progress value)  progress,required TResult Function( PyxisEvent_WindowHidden value)  windowHidden,required TResult Function( PyxisEvent_LockedInBackground value)  lockedInBackground,required TResult Function( PyxisEvent_FileDrop value)  fileDrop,required TResult Function( PyxisEvent_SharedWaiting value)  sharedWaiting,required TResult Function( PyxisEvent_VaultFileReplaced value)  vaultFileReplaced,required TResult Function( PyxisEvent_VaultRepaired value)  vaultRepaired,}){
final _that = this;
switch (_that) {
case PyxisEvent_Progress():
return progress(_that);case PyxisEvent_WindowHidden():
return windowHidden(_that);case PyxisEvent_LockedInBackground():
return lockedInBackground(_that);case PyxisEvent_FileDrop():
return fileDrop(_that);case PyxisEvent_SharedWaiting():
return sharedWaiting(_that);case PyxisEvent_VaultFileReplaced():
return vaultFileReplaced(_that);case PyxisEvent_VaultRepaired():
return vaultRepaired(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( PyxisEvent_Progress value)?  progress,TResult? Function( PyxisEvent_WindowHidden value)?  windowHidden,TResult? Function( PyxisEvent_LockedInBackground value)?  lockedInBackground,TResult? Function( PyxisEvent_FileDrop value)?  fileDrop,TResult? Function( PyxisEvent_SharedWaiting value)?  sharedWaiting,TResult? Function( PyxisEvent_VaultFileReplaced value)?  vaultFileReplaced,TResult? Function( PyxisEvent_VaultRepaired value)?  vaultRepaired,}){
final _that = this;
switch (_that) {
case PyxisEvent_Progress() when progress != null:
return progress(_that);case PyxisEvent_WindowHidden() when windowHidden != null:
return windowHidden(_that);case PyxisEvent_LockedInBackground() when lockedInBackground != null:
return lockedInBackground(_that);case PyxisEvent_FileDrop() when fileDrop != null:
return fileDrop(_that);case PyxisEvent_SharedWaiting() when sharedWaiting != null:
return sharedWaiting(_that);case PyxisEvent_VaultFileReplaced() when vaultFileReplaced != null:
return vaultFileReplaced(_that);case PyxisEvent_VaultRepaired() when vaultRepaired != null:
return vaultRepaired(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( String label,  BigInt done,  BigInt total,  bool cancellable,  bool bytes)?  progress,TResult Function()?  windowHidden,TResult Function()?  lockedInBackground,TResult Function( String phase,  BigInt count,  bool accepted)?  fileDrop,TResult Function( BigInt count)?  sharedWaiting,TResult Function()?  vaultFileReplaced,TResult Function( BigInt pages,  BigInt lost)?  vaultRepaired,required TResult orElse(),}) {final _that = this;
switch (_that) {
case PyxisEvent_Progress() when progress != null:
return progress(_that.label,_that.done,_that.total,_that.cancellable,_that.bytes);case PyxisEvent_WindowHidden() when windowHidden != null:
return windowHidden();case PyxisEvent_LockedInBackground() when lockedInBackground != null:
return lockedInBackground();case PyxisEvent_FileDrop() when fileDrop != null:
return fileDrop(_that.phase,_that.count,_that.accepted);case PyxisEvent_SharedWaiting() when sharedWaiting != null:
return sharedWaiting(_that.count);case PyxisEvent_VaultFileReplaced() when vaultFileReplaced != null:
return vaultFileReplaced();case PyxisEvent_VaultRepaired() when vaultRepaired != null:
return vaultRepaired(_that.pages,_that.lost);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( String label,  BigInt done,  BigInt total,  bool cancellable,  bool bytes)  progress,required TResult Function()  windowHidden,required TResult Function()  lockedInBackground,required TResult Function( String phase,  BigInt count,  bool accepted)  fileDrop,required TResult Function( BigInt count)  sharedWaiting,required TResult Function()  vaultFileReplaced,required TResult Function( BigInt pages,  BigInt lost)  vaultRepaired,}) {final _that = this;
switch (_that) {
case PyxisEvent_Progress():
return progress(_that.label,_that.done,_that.total,_that.cancellable,_that.bytes);case PyxisEvent_WindowHidden():
return windowHidden();case PyxisEvent_LockedInBackground():
return lockedInBackground();case PyxisEvent_FileDrop():
return fileDrop(_that.phase,_that.count,_that.accepted);case PyxisEvent_SharedWaiting():
return sharedWaiting(_that.count);case PyxisEvent_VaultFileReplaced():
return vaultFileReplaced();case PyxisEvent_VaultRepaired():
return vaultRepaired(_that.pages,_that.lost);}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( String label,  BigInt done,  BigInt total,  bool cancellable,  bool bytes)?  progress,TResult? Function()?  windowHidden,TResult? Function()?  lockedInBackground,TResult? Function( String phase,  BigInt count,  bool accepted)?  fileDrop,TResult? Function( BigInt count)?  sharedWaiting,TResult? Function()?  vaultFileReplaced,TResult? Function( BigInt pages,  BigInt lost)?  vaultRepaired,}) {final _that = this;
switch (_that) {
case PyxisEvent_Progress() when progress != null:
return progress(_that.label,_that.done,_that.total,_that.cancellable,_that.bytes);case PyxisEvent_WindowHidden() when windowHidden != null:
return windowHidden();case PyxisEvent_LockedInBackground() when lockedInBackground != null:
return lockedInBackground();case PyxisEvent_FileDrop() when fileDrop != null:
return fileDrop(_that.phase,_that.count,_that.accepted);case PyxisEvent_SharedWaiting() when sharedWaiting != null:
return sharedWaiting(_that.count);case PyxisEvent_VaultFileReplaced() when vaultFileReplaced != null:
return vaultFileReplaced();case PyxisEvent_VaultRepaired() when vaultRepaired != null:
return vaultRepaired(_that.pages,_that.lost);case _:
  return null;

}
}

}

/// @nodoc


class PyxisEvent_Progress extends PyxisEvent {
  const PyxisEvent_Progress({required this.label, required this.done, required this.total, required this.cancellable, required this.bytes}): super._();
  

 final  String label;
 final  BigInt done;
 final  BigInt total;
 final  bool cancellable;
/// True when `done`/`total` count bytes (the UI then shows sizes
/// and a speed); false for counts of files or pages.
 final  bool bytes;

/// Create a copy of PyxisEvent
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PyxisEvent_ProgressCopyWith<PyxisEvent_Progress> get copyWith => _$PyxisEvent_ProgressCopyWithImpl<PyxisEvent_Progress>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PyxisEvent_Progress&&(identical(other.label, label) || other.label == label)&&(identical(other.done, done) || other.done == done)&&(identical(other.total, total) || other.total == total)&&(identical(other.cancellable, cancellable) || other.cancellable == cancellable)&&(identical(other.bytes, bytes) || other.bytes == bytes));
}


@override
int get hashCode {
    return Object.hash(runtimeType,label,done,total,cancellable,bytes);
}

@override
String toString() {
    return 'PyxisEvent.progress(label: $label, done: $done, total: $total, cancellable: $cancellable, bytes: $bytes)';
}


}

/// @nodoc
abstract mixin class $PyxisEvent_ProgressCopyWith<$Res> implements $PyxisEventCopyWith<$Res> {
  factory $PyxisEvent_ProgressCopyWith(PyxisEvent_Progress value, $Res Function(PyxisEvent_Progress) _then) = _$PyxisEvent_ProgressCopyWithImpl;
@useResult
$Res call({
 String label, BigInt done, BigInt total, bool cancellable, bool bytes
});




}
/// @nodoc
class _$PyxisEvent_ProgressCopyWithImpl<$Res>
    implements $PyxisEvent_ProgressCopyWith<$Res> {
  _$PyxisEvent_ProgressCopyWithImpl(this._self, this._then);

  final PyxisEvent_Progress _self;
  final $Res Function(PyxisEvent_Progress) _then;

/// Create a copy of PyxisEvent
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? label = null,Object? done = null,Object? total = null,Object? cancellable = null,Object? bytes = null,}) {
  return _then(PyxisEvent_Progress(
label: null == label ? _self.label : label // ignore: cast_nullable_to_non_nullable
as String,done: null == done ? _self.done : done // ignore: cast_nullable_to_non_nullable
as BigInt,total: null == total ? _self.total : total // ignore: cast_nullable_to_non_nullable
as BigInt,cancellable: null == cancellable ? _self.cancellable : cancellable // ignore: cast_nullable_to_non_nullable
as bool,bytes: null == bytes ? _self.bytes : bytes // ignore: cast_nullable_to_non_nullable
as bool,
  ));
}


}

/// @nodoc


class PyxisEvent_WindowHidden extends PyxisEvent {
  const PyxisEvent_WindowHidden(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PyxisEvent_WindowHidden);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PyxisEvent.windowHidden()';
}


}




/// @nodoc


class PyxisEvent_LockedInBackground extends PyxisEvent {
  const PyxisEvent_LockedInBackground(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PyxisEvent_LockedInBackground);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PyxisEvent.lockedInBackground()';
}


}




/// @nodoc


class PyxisEvent_FileDrop extends PyxisEvent {
  const PyxisEvent_FileDrop({required this.phase, required this.count, required this.accepted}): super._();
  

 final  String phase;
 final  BigInt count;
 final  bool accepted;

/// Create a copy of PyxisEvent
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PyxisEvent_FileDropCopyWith<PyxisEvent_FileDrop> get copyWith => _$PyxisEvent_FileDropCopyWithImpl<PyxisEvent_FileDrop>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PyxisEvent_FileDrop&&(identical(other.phase, phase) || other.phase == phase)&&(identical(other.count, count) || other.count == count)&&(identical(other.accepted, accepted) || other.accepted == accepted));
}


@override
int get hashCode {
    return Object.hash(runtimeType,phase,count,accepted);
}

@override
String toString() {
    return 'PyxisEvent.fileDrop(phase: $phase, count: $count, accepted: $accepted)';
}


}

/// @nodoc
abstract mixin class $PyxisEvent_FileDropCopyWith<$Res> implements $PyxisEventCopyWith<$Res> {
  factory $PyxisEvent_FileDropCopyWith(PyxisEvent_FileDrop value, $Res Function(PyxisEvent_FileDrop) _then) = _$PyxisEvent_FileDropCopyWithImpl;
@useResult
$Res call({
 String phase, BigInt count, bool accepted
});




}
/// @nodoc
class _$PyxisEvent_FileDropCopyWithImpl<$Res>
    implements $PyxisEvent_FileDropCopyWith<$Res> {
  _$PyxisEvent_FileDropCopyWithImpl(this._self, this._then);

  final PyxisEvent_FileDrop _self;
  final $Res Function(PyxisEvent_FileDrop) _then;

/// Create a copy of PyxisEvent
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? phase = null,Object? count = null,Object? accepted = null,}) {
  return _then(PyxisEvent_FileDrop(
phase: null == phase ? _self.phase : phase // ignore: cast_nullable_to_non_nullable
as String,count: null == count ? _self.count : count // ignore: cast_nullable_to_non_nullable
as BigInt,accepted: null == accepted ? _self.accepted : accepted // ignore: cast_nullable_to_non_nullable
as bool,
  ));
}


}

/// @nodoc


class PyxisEvent_SharedWaiting extends PyxisEvent {
  const PyxisEvent_SharedWaiting({required this.count}): super._();
  

 final  BigInt count;

/// Create a copy of PyxisEvent
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PyxisEvent_SharedWaitingCopyWith<PyxisEvent_SharedWaiting> get copyWith => _$PyxisEvent_SharedWaitingCopyWithImpl<PyxisEvent_SharedWaiting>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PyxisEvent_SharedWaiting&&(identical(other.count, count) || other.count == count));
}


@override
int get hashCode {
    return Object.hash(runtimeType,count);
}

@override
String toString() {
    return 'PyxisEvent.sharedWaiting(count: $count)';
}


}

/// @nodoc
abstract mixin class $PyxisEvent_SharedWaitingCopyWith<$Res> implements $PyxisEventCopyWith<$Res> {
  factory $PyxisEvent_SharedWaitingCopyWith(PyxisEvent_SharedWaiting value, $Res Function(PyxisEvent_SharedWaiting) _then) = _$PyxisEvent_SharedWaitingCopyWithImpl;
@useResult
$Res call({
 BigInt count
});




}
/// @nodoc
class _$PyxisEvent_SharedWaitingCopyWithImpl<$Res>
    implements $PyxisEvent_SharedWaitingCopyWith<$Res> {
  _$PyxisEvent_SharedWaitingCopyWithImpl(this._self, this._then);

  final PyxisEvent_SharedWaiting _self;
  final $Res Function(PyxisEvent_SharedWaiting) _then;

/// Create a copy of PyxisEvent
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? count = null,}) {
  return _then(PyxisEvent_SharedWaiting(
count: null == count ? _self.count : count // ignore: cast_nullable_to_non_nullable
as BigInt,
  ));
}


}

/// @nodoc


class PyxisEvent_VaultFileReplaced extends PyxisEvent {
  const PyxisEvent_VaultFileReplaced(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PyxisEvent_VaultFileReplaced);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PyxisEvent.vaultFileReplaced()';
}


}




/// @nodoc


class PyxisEvent_VaultRepaired extends PyxisEvent {
  const PyxisEvent_VaultRepaired({required this.pages, required this.lost}): super._();
  

 final  BigInt pages;
 final  BigInt lost;

/// Create a copy of PyxisEvent
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PyxisEvent_VaultRepairedCopyWith<PyxisEvent_VaultRepaired> get copyWith => _$PyxisEvent_VaultRepairedCopyWithImpl<PyxisEvent_VaultRepaired>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PyxisEvent_VaultRepaired&&(identical(other.pages, pages) || other.pages == pages)&&(identical(other.lost, lost) || other.lost == lost));
}


@override
int get hashCode {
    return Object.hash(runtimeType,pages,lost);
}

@override
String toString() {
    return 'PyxisEvent.vaultRepaired(pages: $pages, lost: $lost)';
}


}

/// @nodoc
abstract mixin class $PyxisEvent_VaultRepairedCopyWith<$Res> implements $PyxisEventCopyWith<$Res> {
  factory $PyxisEvent_VaultRepairedCopyWith(PyxisEvent_VaultRepaired value, $Res Function(PyxisEvent_VaultRepaired) _then) = _$PyxisEvent_VaultRepairedCopyWithImpl;
@useResult
$Res call({
 BigInt pages, BigInt lost
});




}
/// @nodoc
class _$PyxisEvent_VaultRepairedCopyWithImpl<$Res>
    implements $PyxisEvent_VaultRepairedCopyWith<$Res> {
  _$PyxisEvent_VaultRepairedCopyWithImpl(this._self, this._then);

  final PyxisEvent_VaultRepaired _self;
  final $Res Function(PyxisEvent_VaultRepaired) _then;

/// Create a copy of PyxisEvent
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? pages = null,Object? lost = null,}) {
  return _then(PyxisEvent_VaultRepaired(
pages: null == pages ? _self.pages : pages // ignore: cast_nullable_to_non_nullable
as BigInt,lost: null == lost ? _self.lost : lost // ignore: cast_nullable_to_non_nullable
as BigInt,
  ));
}


}

// dart format on
